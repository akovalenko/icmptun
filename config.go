package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
)

type Config struct {
	Mode       string `json:"mode"`
	ServerAddr string `json:"server_addr"`
	ClientAddr string `json:"client_addr"`
	TUNName    string `json:"tun_name"`
	TUNPersist *bool  `json:"tun_persist"`
	MTU        int    `json:"mtu"`
	Keepalive  int    `json:"keepalive"`
}

func (c Config) tunPersist() bool {
	if c.TUNPersist != nil {
		return *c.TUNPersist
	}
	return true
}

var (
	flagConfig     = flag.String("config", "", "path to JSON config file")
	flagMode       = flag.String("mode", "", "client or server")
	flagServerAddr = flag.String("server-addr", "", "server IP address (client mode)")
	flagClientAddr = flag.String("client-addr", "", "expected client IP (server mode, optional)")
	flagTUNName    = flag.String("tun-name", "", "TUN interface name")
	flagTUNPersist = flag.Bool("tun-persist", true, "make TUN interface persistent")
	flagMTU        = flag.Int("mtu", 0, "inner MTU")
	flagKeepalive  = flag.Int("keepalive", 0, "keepalive interval in seconds (client mode)")
)

func loadConfig(path string) (Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Config{}, fmt.Errorf("reading config: %w", err)
	}
	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return Config{}, fmt.Errorf("parsing config: %w", err)
	}
	return cfg, nil
}

func mergeFlags(cfg *Config) {
	set := make(map[string]bool)
	flag.Visit(func(f *flag.Flag) { set[f.Name] = true })

	if set["mode"] {
		cfg.Mode = *flagMode
	}
	if set["server-addr"] {
		cfg.ServerAddr = *flagServerAddr
	}
	if set["client-addr"] {
		cfg.ClientAddr = *flagClientAddr
	}
	if set["tun-name"] {
		cfg.TUNName = *flagTUNName
	}
	if set["tun-persist"] {
		cfg.TUNPersist = flagTUNPersist
	}
	if set["mtu"] {
		cfg.MTU = *flagMTU
	}
	if set["keepalive"] {
		cfg.Keepalive = *flagKeepalive
	}
}

func applyDefaults(cfg *Config) {
	if cfg.TUNName == "" {
		cfg.TUNName = "icmptun0"
	}
	if cfg.MTU == 0 {
		cfg.MTU = 1400
	}
	if cfg.Keepalive == 0 {
		cfg.Keepalive = 5
	}
}

func validate(cfg Config) error {
	switch cfg.Mode {
	case "client":
		if cfg.ServerAddr == "" {
			return fmt.Errorf("server-addr is required in client mode")
		}
	case "server":
		// client-addr is optional
	default:
		return fmt.Errorf("mode must be 'client' or 'server', got %q", cfg.Mode)
	}
	if cfg.MTU < 100 || cfg.MTU > 65000 {
		return fmt.Errorf("mtu must be between 100 and 65000, got %d", cfg.MTU)
	}
	return nil
}
