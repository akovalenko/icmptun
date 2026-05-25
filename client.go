package main

import (
	"context"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/icmp"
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

	nextSeq := func() uint16 { return uint16(seq.Add(1)) }

	// Keepalive
	wg.Add(1)
	go func() {
		defer wg.Done()
		buf := make([]byte, icmpHeaderLen)
		ticker := time.NewTicker(time.Duration(cfg.Keepalive) * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				n := marshalEcho(buf, 8, 0, nextSeq(), 0)
				if _, err := conn.WriteTo(buf[:n], serverAddr); err != nil && ctx.Err() == nil {
					slog.Error("send keepalive", "err", err)
				}
			}
		}
	}()

	// TUN → ICMP: read TUN data directly into buf[8:], fill header, send
	wg.Add(1)
	go func() {
		defer wg.Done()
		buf := make([]byte, icmpHeaderLen+cfg.MTU)
		for {
			n, err := tun.Read(buf[icmpHeaderLen:])
			if err != nil {
				if ctx.Err() != nil {
					return
				}
				slog.Error("tun read", "err", err)
				return
			}
			total := marshalEcho(buf, 8, 0, nextSeq(), n)
			if _, err := conn.WriteTo(buf[:total], serverAddr); err != nil && ctx.Err() == nil {
				slog.Error("send echo request", "err", err)
			}
		}
	}()

	// ICMP → TUN: parse header manually, write data slice directly to TUN
	wg.Add(1)
	go func() {
		defer wg.Done()
		buf := make([]byte, icmpHeaderLen+cfg.MTU+100)
		for {
			n, _, err := conn.ReadFrom(buf)
			if err != nil {
				if ctx.Err() != nil {
					return
				}
				slog.Error("icmp read", "err", err)
				return
			}
			if n <= icmpHeaderLen || buf[0] != 0 {
				continue
			}
			if _, err := tun.Write(buf[icmpHeaderLen:n]); err != nil && ctx.Err() == nil {
				slog.Error("tun write", "err", err)
			}
		}
	}()

	wg.Wait()
	return nil
}
