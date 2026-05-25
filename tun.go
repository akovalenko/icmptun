package main

import "github.com/songgao/water"

func openTUN(cfg Config) (*water.Interface, error) {
	return water.New(water.Config{
		DeviceType: water.TUN,
		PlatformSpecificParams: water.PlatformSpecificParams{
			Name:    cfg.TUNName,
			Persist: cfg.tunPersist(),
		},
	})
}
