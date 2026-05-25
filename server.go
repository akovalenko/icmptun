package main

import (
	"context"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
)

type clientState struct {
	mu    sync.Mutex
	addr  net.Addr
	id    int
	known bool
}

func runServer(ctx context.Context, cfg Config) error {
	tun, err := openTUN(cfg)
	if err != nil {
		return err
	}
	slog.Info("TUN interface opened", "name", tun.Name())

	conn, err := icmp.ListenPacket("ip4:icmp", "0.0.0.0")
	if err != nil {
		tun.Close()
		return err
	}

	var filterIP net.IP
	if cfg.ClientAddr != "" {
		filterIP = net.ParseIP(cfg.ClientAddr)
		if filterIP == nil {
			conn.Close()
			tun.Close()
			return net.InvalidAddrError("invalid client address: " + cfg.ClientAddr)
		}
		slog.Info("filtering by client IP", "addr", cfg.ClientAddr)
	}

	var cs clientState
	var seq atomic.Uint32
	var wg sync.WaitGroup

	go func() {
		<-ctx.Done()
		conn.Close()
		tun.Close()
	}()

	// ICMP → TUN
	wg.Add(1)
	go func() {
		defer wg.Done()
		buf := make([]byte, cfg.MTU+100)
		for {
			n, peer, err := conn.ReadFrom(buf)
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
			if msg.Type != ipv4.ICMPTypeEcho {
				continue
			}

			if filterIP != nil {
				var srcIP net.IP
				switch a := peer.(type) {
				case *net.IPAddr:
					srcIP = a.IP
				case *net.UDPAddr:
					srcIP = a.IP
				}
				if !filterIP.Equal(srcIP) {
					continue
				}
			}

			echo, ok := msg.Body.(*icmp.Echo)
			if !ok {
				continue
			}

			cs.mu.Lock()
			cs.addr = peer
			cs.id = echo.ID
			cs.known = true
			cs.mu.Unlock()

			if len(echo.Data) > 0 {
				if _, err := tun.Write(echo.Data); err != nil && ctx.Err() == nil {
					slog.Error("tun write", "err", err)
				}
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

			cs.mu.Lock()
			if !cs.known {
				cs.mu.Unlock()
				continue
			}
			addr := cs.addr
			id := cs.id
			cs.mu.Unlock()

			s := int(seq.Add(1) & 0xffff)
			msg := icmp.Message{
				Type: ipv4.ICMPTypeEchoReply,
				Body: &icmp.Echo{ID: id, Seq: s, Data: buf[:n]},
			}
			b, err := msg.Marshal(nil)
			if err != nil {
				slog.Error("marshal echo reply", "err", err)
				continue
			}
			if _, err := conn.WriteTo(b, addr); err != nil && ctx.Err() == nil {
				slog.Error("send echo reply", "err", err)
			}
		}
	}()

	wg.Wait()
	return nil
}
