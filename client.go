package main

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"sync/atomic"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/sync/errgroup"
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

	// Validated in validate(), so ParseIP cannot fail here.
	serverAddr := &net.UDPAddr{IP: net.ParseIP(cfg.ServerAddr)}

	var seq atomic.Uint32
	nextSeq := func() uint16 { return uint16(seq.Add(1)) }

	g, ctx := errgroup.WithContext(ctx)

	// Close conn+tun on shutdown to unblock the read loops below.
	g.Go(func() error {
		<-ctx.Done()
		conn.Close()
		tun.Close()
		return nil
	})

	// Keepalive: send failures are non-fatal.
	g.Go(func() error {
		buf := make([]byte, icmpHeaderLen)
		ticker := time.NewTicker(time.Duration(cfg.Keepalive) * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return nil
			case <-ticker.C:
				n := marshalEcho(buf, 8, 0, nextSeq(), 0)
				if _, err := conn.WriteTo(buf[:n], serverAddr); err != nil && ctx.Err() == nil {
					slog.Error("send keepalive", "err", err)
				}
			}
		}
	})

	// TUN → ICMP: read TUN data directly into buf[8:], fill header, send.
	g.Go(func() error {
		buf := make([]byte, icmpHeaderLen+cfg.MTU)
		for {
			n, err := tun.Read(buf[icmpHeaderLen:])
			if err != nil {
				if ctx.Err() != nil {
					return nil
				}
				return fmt.Errorf("tun read: %w", err)
			}
			total := marshalEcho(buf, 8, 0, nextSeq(), n)
			if _, err := conn.WriteTo(buf[:total], serverAddr); err != nil && ctx.Err() == nil {
				slog.Error("send echo request", "err", err)
			}
		}
	})

	// ICMP → TUN: parse header manually, write data slice directly to TUN.
	g.Go(func() error {
		buf := make([]byte, icmpHeaderLen+cfg.MTU+100)
		for {
			n, _, err := conn.ReadFrom(buf)
			if err != nil {
				if ctx.Err() != nil {
					return nil
				}
				return fmt.Errorf("icmp read: %w", err)
			}
			if n <= icmpHeaderLen || buf[0] != 0 {
				continue
			}
			if _, err := tun.Write(buf[icmpHeaderLen:n]); err != nil && ctx.Err() == nil {
				slog.Error("tun write", "err", err)
			}
		}
	})

	return g.Wait()
}
