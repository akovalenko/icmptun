package main

import (
	"context"
	"flag"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
)

func main() {
	flag.Parse()

	var cfg Config
	if *flagConfig != "" {
		var err error
		cfg, err = loadConfig(*flagConfig)
		if err != nil {
			slog.Error("load config", "err", err)
			os.Exit(1)
		}
	}
	mergeFlags(&cfg)
	applyDefaults(&cfg)

	if err := validate(cfg); err != nil {
		slog.Error("invalid config", "err", err)
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	slog.Info("starting", "mode", cfg.Mode, "tun", cfg.TUNName, "mtu", cfg.MTU)

	var err error
	switch cfg.Mode {
	case "client":
		err = runClient(ctx, cfg)
	case "server":
		err = runServer(ctx, cfg)
	}

	if err != nil {
		slog.Error("fatal", "err", err)
		os.Exit(1)
	}
}
