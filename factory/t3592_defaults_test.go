// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0

package factory

import "testing"

// An absent T3592 block is filled in as T3591's is: enabled, four retransmissions, and the value
// left to automatic resolution.
func TestSetT3592DefaultsFillsAnAbsentBlock(t *testing.T) {
	SmfConfig = Config{Configuration: &Configuration{}}
	setT3592Defaults()

	cfg := SmfConfig.Configuration.T3592
	if cfg == nil {
		t.Fatal("T3592 configuration must not be left nil")
	}
	if cfg.Enable == nil || !*cfg.Enable {
		t.Error("T3592 must be enabled when no configuration is supplied")
	}
	if cfg.MaxRetryTimes != 4 {
		t.Errorf("MaxRetryTimes = %d, want 4 (TS 24.501 subclause 6.3.3.5 item a)", cfg.MaxRetryTimes)
	}
	if cfg.ExpireTime != 0 {
		t.Errorf("ExpireTime = %s, want 0 so that the value resolves automatically", cfg.ExpireTime)
	}
}

// An explicit false is honoured, and the T3591 block is left alone.
func TestSetT3592DefaultsHonoursAnExplicitDisable(t *testing.T) {
	SmfConfig = Config{Configuration: &Configuration{}}
	disable := false
	SmfConfig.Configuration.T3592 = &TimerValue{Enable: &disable}
	setT3592Defaults()

	if cfg := SmfConfig.Configuration.T3592; cfg.Enable == nil || *cfg.Enable {
		t.Error("an explicit enable: false must be preserved")
	}
	if SmfConfig.Configuration.T3591 != nil {
		t.Error("defaulting T3592 must not touch the T3591 block")
	}
}

func TestSetT3592DefaultsToleratesAbsentConfiguration(t *testing.T) {
	SmfConfig = Config{}
	setT3592Defaults()
	if SmfConfig.Configuration != nil {
		t.Fatal("defaulting must not invent a Configuration block")
	}
}
