// Copyright 2026 PingCAP, Inc.
// SPDX-License-Identifier: Apache-2.0

package backend

import (
	"context"
	"crypto/tls"
	"net"
	"sync/atomic"

	"github.com/pingcap/tiproxy/lib/config"
	"github.com/pingcap/tiproxy/pkg/balance/observer"
	"github.com/pingcap/tiproxy/pkg/proxy/shadow"
	"go.uber.org/zap"
)

// ShadowStatusSnapshot is returned by the HTTP status API to expose live shadow
// configuration, pool health, and per-category coverage counters.
type ShadowStatusSnapshot struct {
	Enabled         bool                     `json:"enabled"`
	TsMode          string                   `json:"ts_mode"`
	HealthyBackends int                      `json:"healthy_backends"`
	Backends        []observer.ShadowBackend `json:"backends"`
	QueuedBytes     int64                    `json:"queued_bytes"`
	Counters        shadow.StatsSnapshot     `json:"counters"`
}

// ShadowDialFunc dials a shadow backend address within an optional cluster name.
type ShadowDialFunc func(ctx context.Context, network, addr, clusterName string) (net.Conn, error)

// ShadowManager coordinates process-wide shadow-read resources (read-only pool,
// global queue byte budget, concurrency semaphore, classifier, and coverage stats).
type ShadowManager struct {
	logger           *zap.Logger
	pool             observer.ShadowBackendPool
	cfgGetter        config.ConfigGetter
	classifier       *shadow.Classifier
	stats            *shadow.Stats
	dialContext      ShadowDialFunc
	backendTLSGetter func() *tls.Config

	globalQueueBytes atomic.Int64
	sem              chan struct{}
}

func NewShadowManager(
	logger *zap.Logger,
	pool observer.ShadowBackendPool,
	cfgGetter config.ConfigGetter,
	dialContext ShadowDialFunc,
	backendTLSGetter func() *tls.Config,
) *ShadowManager {
	if dialContext == nil {
		dialContext = func(ctx context.Context, network, addr, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, addr)
		}
	}
	maxConc := 64
	if cfgGetter != nil {
		if cfg := cfgGetter.GetConfig(); cfg != nil && cfg.Shadow.MaxConcurrency > 0 {
			maxConc = cfg.Shadow.MaxConcurrency
		}
	}
	return &ShadowManager{
		logger:           logger,
		pool:             pool,
		cfgGetter:        cfgGetter,
		classifier:       shadow.NewClassifier(),
		stats:            shadow.NewStats(),
		dialContext:      dialContext,
		backendTLSGetter: backendTLSGetter,
		sem:              make(chan struct{}, maxConc),
	}
}

func (m *ShadowManager) Config() config.ShadowConfig {
	if m == nil || m.cfgGetter == nil {
		return config.DefaultShadow()
	}
	cfg := m.cfgGetter.GetConfig()
	if cfg == nil {
		return config.DefaultShadow()
	}
	return cfg.Shadow
}

func (m *ShadowManager) Enabled() bool {
	return m != nil && m.Config().Enabled
}

func (m *ShadowManager) Stats() *shadow.Stats {
	return m.stats
}

func (m *ShadowManager) Classifier() *shadow.Classifier {
	return m.classifier
}

func (m *ShadowManager) Pool() observer.ShadowBackendPool {
	return m.pool
}

func (m *ShadowManager) StatusSnapshot() ShadowStatusSnapshot {
	cfg := m.Config()
	snap := ShadowStatusSnapshot{
		Enabled:     cfg.Enabled,
		TsMode:      cfg.TsMode,
		QueuedBytes: m.globalQueueBytes.Load(),
		Counters:    m.stats.Snapshot(),
	}
	if m.pool != nil {
		snap.Backends = m.pool.Snapshot()
		snap.HealthyBackends = len(snap.Backends)
	}
	return snap
}

func (m *ShadowManager) tryReserveGlobalBytes(n int64, limit int64) bool {
	if n <= 0 {
		return true
	}
	if limit <= 0 {
		m.globalQueueBytes.Add(n)
		return true
	}
	for {
		cur := m.globalQueueBytes.Load()
		if cur+n > limit {
			return false
		}
		if m.globalQueueBytes.CompareAndSwap(cur, cur+n) {
			return true
		}
	}
}

func (m *ShadowManager) releaseGlobalBytes(n int64) {
	if n > 0 {
		m.globalQueueBytes.Add(-n)
	}
}

func (m *ShadowManager) acquireSlot(ctx context.Context) bool {
	select {
	case m.sem <- struct{}{}:
		return true
	case <-ctx.Done():
		return false
	}
}

func (m *ShadowManager) releaseSlot() {
	<-m.sem
}

func (m *ShadowManager) backendTLS() *tls.Config {
	if m.backendTLSGetter == nil {
		return nil
	}
	return m.backendTLSGetter()
}

func (m *ShadowManager) tsProvider(cfg config.ShadowConfig) shadow.ShadowReadTsProvider {
	switch cfg.TsMode {
	case config.ShadowTsModeUnpinnedFresh:
		return shadow.UnpinnedFreshTsProvider{}
	default:
		return &shadow.LastQueryInfoTsProvider{
			SafeLastStmtState: cfg.SafeLastStmtState,
			SkipPkUkPointGet:  cfg.SkipPkUkPointGet,
			Stats:             m.stats,
		}
	}
}
