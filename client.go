package main

import (
	"context"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
)

func runClient(ctx context.Context, cfg Config) error {
	tun, err := openTUN(cfg)
	if err != nil {
		return err
	}
	slog.Info("TUN interface opened", "name", tun.Name())

	conn, err := icmp.ListenPacket("udp4", "")
	if err != nil {
		tun.Close()
		return err
	}

	serverAddr := &net.UDPAddr{IP: net.ParseIP(cfg.ServerAddr)}
	if serverAddr.IP == nil {
		conn.Close()
		tun.Close()
		return net.InvalidAddrError("invalid server address: " + cfg.ServerAddr)
	}

	var seq atomic.Uint32
	var wg sync.WaitGroup

	go func() {
		<-ctx.Done()
		conn.Close()
		tun.Close()
	}()

	sendEcho := func(data []byte) {
		s := int(seq.Add(1) & 0xffff)
		msg := icmp.Message{
			Type: ipv4.ICMPTypeEcho,
			Body: &icmp.Echo{Seq: s, Data: data},
		}
		b, err := msg.Marshal(nil)
		if err != nil {
			slog.Error("marshal echo request", "err", err)
			return
		}
		if _, err := conn.WriteTo(b, serverAddr); err != nil && ctx.Err() == nil {
			slog.Error("send echo request", "err", err)
		}
	}

	// Keepalive
	wg.Add(1)
	go func() {
		defer wg.Done()
		ticker := time.NewTicker(time.Duration(cfg.Keepalive) * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				sendEcho(nil)
			}
		}
	}()

	// TUN → ICMP
	wg.Add(1)
	go func() {
		defer wg.Done()
		buf := make([]byte, cfg.MTU)
		for {
			n, err := tun.Read(buf)
			if err != nil {
				if ctx.Err() != nil {
					return
				}
				slog.Error("tun read", "err", err)
				return
			}
			sendEcho(buf[:n])
		}
	}()

	// ICMP → TUN
	wg.Add(1)
	go func() {
		defer wg.Done()
		buf := make([]byte, cfg.MTU+100)
		for {
			n, _, err := conn.ReadFrom(buf)
			if err != nil {
				if ctx.Err() != nil {
					return
				}
				slog.Error("icmp read", "err", err)
				return
			}
			msg, err := icmp.ParseMessage(1, buf[:n])
			if err != nil {
				slog.Debug("parse icmp", "err", err)
				continue
			}
			if msg.Type != ipv4.ICMPTypeEchoReply {
				continue
			}
			echo, ok := msg.Body.(*icmp.Echo)
			if !ok || len(echo.Data) == 0 {
				continue
			}
			if _, err := tun.Write(echo.Data); err != nil && ctx.Err() == nil {
				slog.Error("tun write", "err", err)
			}
		}
	}()

	wg.Wait()
	return nil
}
