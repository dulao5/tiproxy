// Copyright 2026 PingCAP, Inc.
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"testing"
	"time"

	"github.com/BurntSushi/toml"
	"github.com/stretchr/testify/require"
)

func TestShadowConfigDefaultsAndCheck(t *testing.T) {
	cfg := NewConfig()
	require.False(t, cfg.Shadow.Enabled)
	require.Equal(t, ShadowTsModeLastQueryInfo, cfg.Shadow.TsMode)
	require.True(t, cfg.Shadow.SkipPkUkPointGet)
	require.True(t, cfg.Shadow.SafeLastStmtState)
	require.False(t, cfg.Shadow.IncludeExplain)
	require.Equal(t, 1.0, cfg.Shadow.SampleRate)
	require.Equal(t, 256, cfg.Shadow.MaxConnQueueLen)
	require.Equal(t, int64(16*1024*1024), cfg.Shadow.MaxConnQueueBytes)
	require.Equal(t, int64(256*1024*1024), cfg.Shadow.MaxTotalQueueBytes)
	require.Equal(t, 64, cfg.Shadow.MaxConcurrency)
	require.Equal(t, 30*time.Second, cfg.Shadow.ExecTimeout)
	require.Equal(t, 5*time.Second, cfg.Shadow.TokenVerifyTimeout)
	require.Equal(t, 60*time.Second, cfg.Shadow.MaxQueueAge)
	require.NoError(t, cfg.Check())

	// TOML round-trip with static backends and unpinned_fresh mode.
	raw := []byte(`
[shadow]
enabled = true
ts-mode = "unpinned_fresh"
skip-pk-uk-point-get = false
backends = [" 127.0.0.1:27001 ", "127.0.0.1:27002"]
include-explain = true
safe-last-stmt-state = false
sample-rate = 0.25
max-conn-queue-len = 128
max-conn-queue-bytes = 8388608
max-total-queue-bytes = 67108864
max-concurrency = 16
exec-timeout = "10s"
token-verify-timeout = "2s"
max-queue-age = "15s"
`)
	parsed := NewConfig()
	require.NoError(t, toml.Unmarshal(raw, parsed))
	require.NoError(t, parsed.Check())
	require.True(t, parsed.Shadow.Enabled)
	require.Equal(t, ShadowTsModeUnpinnedFresh, parsed.Shadow.TsMode)
	require.False(t, parsed.Shadow.SkipPkUkPointGet)
	require.Equal(t, []string{"127.0.0.1:27001", "127.0.0.1:27002"}, parsed.Shadow.Backends)
	require.True(t, parsed.Shadow.IncludeExplain)
	require.False(t, parsed.Shadow.SafeLastStmtState)
	require.Equal(t, 0.25, parsed.Shadow.SampleRate)
	require.Equal(t, 128, parsed.Shadow.MaxConnQueueLen)
	require.Equal(t, int64(8388608), parsed.Shadow.MaxConnQueueBytes)
	require.Equal(t, int64(67108864), parsed.Shadow.MaxTotalQueueBytes)
	require.Equal(t, 16, parsed.Shadow.MaxConcurrency)
	require.Equal(t, 10*time.Second, parsed.Shadow.ExecTimeout)
	require.Equal(t, 2*time.Second, parsed.Shadow.TokenVerifyTimeout)
	require.Equal(t, 15*time.Second, parsed.Shadow.MaxQueueAge)

	// Clone isolates Shadow.Backends slice.
	cloned := parsed.Clone()
	parsed.Shadow.Backends[0] = "127.0.0.1:29999"
	require.Equal(t, "127.0.0.1:27001", cloned.Shadow.Backends[0])

	// Zero sample-rate is preserved (0% sampling).
	zeroSample := NewConfig()
	zeroSample.Shadow.SampleRate = 0
	require.NoError(t, zeroSample.Check())
	require.Equal(t, 0.0, zeroSample.Shadow.SampleRate)

	// Invalid configs are rejected.
	for name, mutate := range map[string]func(*ShadowConfig){
		"invalid ts-mode":        func(s *ShadowConfig) { s.TsMode = "bogus" },
		"negative sample-rate":   func(s *ShadowConfig) { s.SampleRate = -0.1 },
		"sample-rate > 1":        func(s *ShadowConfig) { s.SampleRate = 1.1 },
		"empty backend addr":     func(s *ShadowConfig) { s.Backends = []string{" "} },
		"bad backend host:port":  func(s *ShadowConfig) { s.Backends = []string{"127.0.0.1"} },
		"negative queue len":     func(s *ShadowConfig) { s.MaxConnQueueLen = -1 },
		"negative queue bytes":   func(s *ShadowConfig) { s.MaxConnQueueBytes = -1 },
		"negative total bytes":   func(s *ShadowConfig) { s.MaxTotalQueueBytes = -1 },
		"negative concurrency":   func(s *ShadowConfig) { s.MaxConcurrency = -1 },
		"negative exec timeout":  func(s *ShadowConfig) { s.ExecTimeout = -time.Second },
		"negative token timeout": func(s *ShadowConfig) { s.TokenVerifyTimeout = -time.Second },
		"negative max queue age": func(s *ShadowConfig) { s.MaxQueueAge = -time.Second },
	} {
		t.Run(name, func(t *testing.T) {
			c := NewConfig()
			mutate(&c.Shadow)
			require.ErrorIs(t, c.Check(), ErrInvalidConfigValue)
		})
	}
}
