package main

import (
	"flag"
	"testing"
)

func TestValidate(t *testing.T) {
	tests := []struct {
		name    string
		cfg     Config
		wantErr bool
	}{
		{"valid client", Config{Mode: "client", ServerAddr: "1.2.3.4", MTU: 1400, Keepalive: 5}, false},
		{"client missing server", Config{Mode: "client", MTU: 1400, Keepalive: 5}, true},
		{"client bad server ip", Config{Mode: "client", ServerAddr: "not-an-ip", MTU: 1400, Keepalive: 5}, true},
		{"client zero keepalive", Config{Mode: "client", ServerAddr: "1.2.3.4", MTU: 1400, Keepalive: 0}, true},
		{"client negative keepalive", Config{Mode: "client", ServerAddr: "1.2.3.4", MTU: 1400, Keepalive: -1}, true},
		{"valid server no filter", Config{Mode: "server", MTU: 1400}, false},
		{"valid server with filter", Config{Mode: "server", ClientAddr: "5.6.7.8", MTU: 1400}, false},
		{"server bad client ip", Config{Mode: "server", ClientAddr: "nope", MTU: 1400}, true},
		{"bad mode", Config{Mode: "frob", MTU: 1400}, true},
		{"empty mode", Config{MTU: 1400}, true},
		{"mtu too small", Config{Mode: "server", MTU: 50}, true},
		{"mtu too large", Config{Mode: "server", MTU: 70000}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := validate(tt.cfg); (err != nil) != tt.wantErr {
				t.Errorf("validate() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestApplyDefaults(t *testing.T) {
	t.Run("empty config gets defaults", func(t *testing.T) {
		var cfg Config
		applyDefaults(&cfg)
		if cfg.TUNName != "icmptun0" {
			t.Errorf("TUNName = %q, want icmptun0", cfg.TUNName)
		}
		if cfg.MTU != 1400 {
			t.Errorf("MTU = %d, want 1400", cfg.MTU)
		}
		if cfg.Keepalive != 5 {
			t.Errorf("Keepalive = %d, want 5", cfg.Keepalive)
		}
	})
	t.Run("set values are preserved", func(t *testing.T) {
		cfg := Config{TUNName: "tun9", MTU: 1200, Keepalive: 30}
		applyDefaults(&cfg)
		if cfg.TUNName != "tun9" || cfg.MTU != 1200 || cfg.Keepalive != 30 {
			t.Errorf("defaults overwrote set values: %+v", cfg)
		}
	})
}

// withFlags rebinds the package-level flag variables to an isolated FlagSet
// parsed from args, so mergeFlags can be exercised without the global flag
// state leaking between tests. Original state is restored on cleanup.
func withFlags(t *testing.T, args []string) {
	t.Helper()

	saveCL := flag.CommandLine
	sMode, sServer, sClient, sTUN, sPersist, sMTU, sBuf, sKeep :=
		flagMode, flagServerAddr, flagClientAddr, flagTUNName, flagTUNPersist, flagMTU, flagBufSize, flagKeepalive
	t.Cleanup(func() {
		flag.CommandLine = saveCL
		flagMode, flagServerAddr, flagClientAddr, flagTUNName, flagTUNPersist, flagMTU, flagBufSize, flagKeepalive =
			sMode, sServer, sClient, sTUN, sPersist, sMTU, sBuf, sKeep
	})

	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	flag.CommandLine = fs
	flagMode = fs.String("mode", "", "")
	flagServerAddr = fs.String("server-addr", "", "")
	flagClientAddr = fs.String("client-addr", "", "")
	flagTUNName = fs.String("tun-name", "", "")
	flagTUNPersist = fs.Bool("tun-persist", true, "")
	flagMTU = fs.Int("mtu", 0, "")
	flagBufSize = fs.Int("buf-size", 0, "")
	flagKeepalive = fs.Int("keepalive", 0, "")
	if err := fs.Parse(args); err != nil {
		t.Fatalf("parse flags: %v", err)
	}
}

func TestMergeFlags(t *testing.T) {
	t.Run("set flags override config", func(t *testing.T) {
		withFlags(t, []string{"-mode=server", "-mtu=1500", "-tun-persist=false"})
		cfg := Config{Mode: "client", ServerAddr: "1.2.3.4", MTU: 1400}
		mergeFlags(&cfg)

		if cfg.Mode != "server" {
			t.Errorf("Mode = %q, want server", cfg.Mode)
		}
		if cfg.MTU != 1500 {
			t.Errorf("MTU = %d, want 1500", cfg.MTU)
		}
		if cfg.ServerAddr != "1.2.3.4" {
			t.Errorf("ServerAddr = %q, want 1.2.3.4 (unset flag must not clobber)", cfg.ServerAddr)
		}
		if cfg.TUNPersist == nil || *cfg.TUNPersist {
			t.Errorf("TUNPersist = %v, want false", cfg.TUNPersist)
		}
	})

	t.Run("unset flags leave config untouched", func(t *testing.T) {
		withFlags(t, nil)
		cfg := Config{Mode: "client", ServerAddr: "9.9.9.9", MTU: 1300}
		want := cfg
		mergeFlags(&cfg)
		if cfg != want {
			t.Errorf("mergeFlags changed config with no flags set: got %+v, want %+v", cfg, want)
		}
	})
}
