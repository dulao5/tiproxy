// Copyright 2026 PingCAP, Inc.
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"net"
	"strings"
	"time"

	"github.com/pingcap/tiproxy/lib/util/errors"
)

const (
	ShadowTsModeLastQueryInfo = "last_query_info"
	ShadowTsModeUnpinnedFresh = "unpinned_fresh"
	ShadowTsModePdInjected    = "pd_injected"

	defaultShadowSampleRate         = 1.0
	defaultShadowMaxConnQueueLen    = 256
	defaultShadowMaxConnQueueBytes  = 16 * 1024 * 1024
	defaultShadowMaxTotalQueueBytes = 256 * 1024 * 1024
	defaultShadowMaxConcurrency     = 64
	defaultShadowExecTimeout        = 30 * time.Second
	defaultShadowTokenVerifyTimeout = 5 * time.Second
	defaultShadowMaxQueueAge        = 60 * time.Second
)

// ShadowConfig configures asynchronous shadow-read routing to read-only backends.
type ShadowConfig struct {
	Enabled          bool   `yaml:"enabled" toml:"enabled" json:"enabled" reloadable:"true"`
	TsMode           string `yaml:"ts-mode" toml:"ts-mode" json:"ts-mode" reloadable:"true"`
	SkipPkUkPointGet bool   `yaml:"skip-pk-uk-point-get" toml:"skip-pk-uk-point-get" json:"skip-pk-uk-point-get" reloadable:"true"`
	// Backends is an optional static list of shadow backend SQL addresses ("host:port").
	// Unlike PD-discovered read-only backends, static entries have no status port and skip
	// the HTTP /config signing-cert probe; operators using static Backends must ensure each
	// target node is configured with security.session-token-signing-cert and is not listed
	// in any primary namespace's static backend.instances.
	Backends          []string `yaml:"backends,omitempty" toml:"backends,omitempty" json:"backends,omitempty" reloadable:"true"`
	IncludeExplain    bool     `yaml:"include-explain" toml:"include-explain" json:"include-explain" reloadable:"true"`
	SafeLastStmtState bool     `yaml:"safe-last-stmt-state" toml:"safe-last-stmt-state" json:"safe-last-stmt-state" reloadable:"true"`
	SampleRate        float64  `yaml:"sample-rate" toml:"sample-rate" json:"sample-rate" reloadable:"true"`
	// MaxConnQueueLen applies to newly created client connections.
	MaxConnQueueLen    int   `yaml:"max-conn-queue-len" toml:"max-conn-queue-len" json:"max-conn-queue-len" reloadable:"true"`
	MaxConnQueueBytes  int64 `yaml:"max-conn-queue-bytes" toml:"max-conn-queue-bytes" json:"max-conn-queue-bytes" reloadable:"true"`
	MaxTotalQueueBytes int64 `yaml:"max-total-queue-bytes" toml:"max-total-queue-bytes" json:"max-total-queue-bytes" reloadable:"true"`
	// MaxConcurrency is fixed at process startup.
	MaxConcurrency     int           `yaml:"max-concurrency" toml:"max-concurrency" json:"max-concurrency" reloadable:"false"`
	ExecTimeout        time.Duration `yaml:"exec-timeout" toml:"exec-timeout" json:"exec-timeout" reloadable:"true"`
	TokenVerifyTimeout time.Duration `yaml:"token-verify-timeout" toml:"token-verify-timeout" json:"token-verify-timeout" reloadable:"true"`
	MaxQueueAge        time.Duration `yaml:"max-queue-age" toml:"max-queue-age" json:"max-queue-age" reloadable:"true"`
}

func DefaultShadow() ShadowConfig {
	return ShadowConfig{
		Enabled:            false,
		TsMode:             ShadowTsModeLastQueryInfo,
		SkipPkUkPointGet:   true,
		IncludeExplain:     false,
		SafeLastStmtState:  true,
		SampleRate:         defaultShadowSampleRate,
		MaxConnQueueLen:    defaultShadowMaxConnQueueLen,
		MaxConnQueueBytes:  defaultShadowMaxConnQueueBytes,
		MaxTotalQueueBytes: defaultShadowMaxTotalQueueBytes,
		MaxConcurrency:     defaultShadowMaxConcurrency,
		ExecTimeout:        defaultShadowExecTimeout,
		TokenVerifyTimeout: defaultShadowTokenVerifyTimeout,
		MaxQueueAge:        defaultShadowMaxQueueAge,
	}
}

func (s *ShadowConfig) Check() error {
	switch s.TsMode {
	case ShadowTsModeLastQueryInfo, ShadowTsModeUnpinnedFresh, ShadowTsModePdInjected:
	case "":
		s.TsMode = ShadowTsModeLastQueryInfo
	default:
		return errors.Wrapf(ErrInvalidConfigValue, "invalid shadow.ts-mode: %s", s.TsMode)
	}

	if s.SampleRate < 0 || s.SampleRate > 1 {
		return errors.Wrapf(ErrInvalidConfigValue, "shadow.sample-rate must be between 0 and 1")
	}

	for i, addr := range s.Backends {
		trimmed := strings.TrimSpace(addr)
		if trimmed == "" {
			return errors.Wrapf(ErrInvalidConfigValue, "shadow.backends contains an empty address")
		}
		if _, _, err := net.SplitHostPort(trimmed); err != nil {
			return errors.Wrapf(ErrInvalidConfigValue, "invalid shadow.backends address %q: %v", addr, err)
		}
		s.Backends[i] = trimmed
	}

	if s.MaxConnQueueLen < 0 {
		return errors.Wrapf(ErrInvalidConfigValue, "shadow.max-conn-queue-len must be non-negative")
	}
	if s.MaxConnQueueLen == 0 {
		s.MaxConnQueueLen = defaultShadowMaxConnQueueLen
	}

	if s.MaxConnQueueBytes < 0 {
		return errors.Wrapf(ErrInvalidConfigValue, "shadow.max-conn-queue-bytes must be non-negative")
	}
	if s.MaxConnQueueBytes == 0 {
		s.MaxConnQueueBytes = defaultShadowMaxConnQueueBytes
	}

	if s.MaxTotalQueueBytes < 0 {
		return errors.Wrapf(ErrInvalidConfigValue, "shadow.max-total-queue-bytes must be non-negative")
	}
	if s.MaxTotalQueueBytes == 0 {
		s.MaxTotalQueueBytes = defaultShadowMaxTotalQueueBytes
	}

	if s.MaxConcurrency < 0 {
		return errors.Wrapf(ErrInvalidConfigValue, "shadow.max-concurrency must be non-negative")
	}
	if s.MaxConcurrency == 0 {
		s.MaxConcurrency = defaultShadowMaxConcurrency
	}

	if s.ExecTimeout < 0 {
		return errors.Wrapf(ErrInvalidConfigValue, "shadow.exec-timeout must be non-negative")
	}
	if s.ExecTimeout == 0 {
		s.ExecTimeout = defaultShadowExecTimeout
	}

	if s.TokenVerifyTimeout < 0 {
		return errors.Wrapf(ErrInvalidConfigValue, "shadow.token-verify-timeout must be non-negative")
	}
	if s.TokenVerifyTimeout == 0 {
		s.TokenVerifyTimeout = defaultShadowTokenVerifyTimeout
	}

	if s.MaxQueueAge < 0 {
		return errors.Wrapf(ErrInvalidConfigValue, "shadow.max-queue-age must be non-negative")
	}
	if s.MaxQueueAge == 0 {
		s.MaxQueueAge = defaultShadowMaxQueueAge
	}

	return nil
}
