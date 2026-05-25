package main

import (
	"context"
	"encoding/binary"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"

	"golang.org/x/net/ipv4"
)

type clientInfo struct {
	addr net.Addr
	id   uint16
}

func runServer(ctx context.Context, cfg Config) error {
	tun, err := openTUN(cfg)
	if err != nil {
		return err
	}
	slog.Info("TUN interface opened", "name", tun.Name())

	rawConn, err := net.ListenPacket("ip4:icmp", "0.0.0.0")
	if err != nil {
		tun.Close()
		return err
	}

	if cfg.BufSize > 0 {
		if c, ok := rawConn.(*net.IPConn); ok {
			c.SetReadBuffer(cfg.BufSize)
			c.SetWriteBuffer(cfg.BufSize)
			slog.Info("socket buffers set", "size", cfg.BufSize)
		}
	}

	// ipv4.PacketConn strips IP header on reads and provides kernel-level ICMP filtering
	p4 := ipv4.NewPacketConn(rawConn)
	var f ipv4.ICMPFilter
	f.SetAll(true)
	f.Accept(ipv4.ICMPTypeEcho)
	if err := p4.SetICMPFilter(&f); err != nil {
		slog.Warn("set ICMP filter", "err", err)
	}

	var filterIP net.IP
	if cfg.ClientAddr != "" {
		filterIP = net.ParseIP(cfg.ClientAddr)
		if filterIP == nil {
			rawConn.Close()
			tun.Close()
			return net.InvalidAddrError("invalid client address: " + cfg.ClientAddr)
		}
		slog.Info("filtering by client IP", "addr", cfg.ClientAddr)
	}

	var client atomic.Pointer[clientInfo]
	var seq atomic.Uint32
	var wg sync.WaitGroup

	go func() {
		<-ctx.Done()
		rawConn.Close()
		tun.Close()
	}()

	// ICMP → TUN
	wg.Add(1)
	go func() {
		defer wg.Done()
		buf := make([]byte, icmpHeaderLen+cfg.MTU+100)
		for {
			n, _, peer, err := p4.ReadFrom(buf)
			if err != nil {
				if ctx.Err() != nil {
					return
				}
				slog.Error("icmp read", "err", err)
				return
			}
			if n < icmpHeaderLen || buf[0] != 8 {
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

			id := binary.BigEndian.Uint16(buf[4:6])
			client.Store(&clientInfo{addr: peer, id: id})

			if n > icmpHeaderLen {
				if _, err := tun.Write(buf[icmpHeaderLen:n]); err != nil && ctx.Err() == nil {
					slog.Error("tun write", "err", err)
				}
			}
		}
	}()

	// TUN → ICMP: read TUN data into buf[8:], fill header, send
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

			info := client.Load()
			if info == nil {
				continue
			}

			total := marshalEcho(buf, 0, info.id, uint16(seq.Add(1)), n)
			if _, err := rawConn.WriteTo(buf[:total], info.addr); err != nil && ctx.Err() == nil {
				slog.Error("send echo reply", "err", err)
			}
		}
	}()

	wg.Wait()
	return nil
}
