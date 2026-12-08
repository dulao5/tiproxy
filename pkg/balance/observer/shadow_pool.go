// Copyright 2026 PingCAP, Inc.
// SPDX-License-Identifier: Apache-2.0

package observer

import (
	"context"
	"slices"
	"sort"
	"sync"

	"github.com/pingcap/tiproxy/lib/config"
	"github.com/pingcap/tiproxy/pkg/util/waitgroup"
	"go.uber.org/zap"
)

const shadowPoolSubscriberName = "shadow_pool"

// ShadowBackend describes a healthy read-only backend selected for shadow execution.
type ShadowBackend struct {
	BackendID          string
	Addr               string
	ClusterName        string
	ServerVersion      string
	Local              bool
	SupportRedirection bool
}

// ShadowBackendPool selects healthy read-only backends for shadow connections.
type ShadowBackendPool interface {
	Acquire() (ShadowBackend, bool)
	Release(backendID string)
	HealthyCount() int
	Snapshot() []ShadowBackend
	Close()
}

var _ ShadowBackendPool = (*ShadowPool)(nil)

// ShadowPool tracks healthy, redirection-capable read-only backends observed by
// a dedicated shadow BackendObserver and selects targets preferring local AZ
// and lowest active shadow connection count.
type ShadowPool struct {
	mu          sync.Mutex
	logger      *zap.Logger
	observer    BackendObserver
	healthCh    <-chan HealthResult
	cfgGetter   config.ConfigGetter
	cfgCh       <-chan *config.Config
	cancelFunc  context.CancelFunc
	wg          waitgroup.WaitGroup
	backends    map[string]*BackendHealth
	activeConns map[string]int
	rrCursor    uint64
	lastEnabled bool
	lastStatic  []string
}

func NewShadowPool(logger *zap.Logger) *ShadowPool {
	return &ShadowPool{
		logger:      logger,
		backends:    make(map[string]*BackendHealth),
		activeConns: make(map[string]int),
	}
}

func (p *ShadowPool) Init(ctx context.Context, ob BackendObserver, cfgGetter config.ConfigGetter, cfgCh <-chan *config.Config) {
	p.mu.Lock()
	p.observer = ob
	p.cfgGetter = cfgGetter
	p.cfgCh = cfgCh
	if cfgGetter != nil {
		if cfg := cfgGetter.GetConfig(); cfg != nil {
			p.lastEnabled = cfg.Shadow.Enabled
			p.lastStatic = slices.Clone(cfg.Shadow.Backends)
		}
	}
	if ob != nil {
		p.healthCh = ob.Subscribe(shadowPoolSubscriberName)
	}
	childCtx, cancelFunc := context.WithCancel(ctx)
	p.cancelFunc = cancelFunc
	p.mu.Unlock()

	p.wg.RunWithRecover(func() {
		p.watchLoop(childCtx)
	}, nil, p.logger)
}

func (p *ShadowPool) watchLoop(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case result, ok := <-p.healthCh:
			if !ok {
				return
			}
			p.updateHealth(result)
		case cfg, ok := <-p.cfgCh:
			if !ok {
				p.cfgCh = nil
				continue
			}
			p.onConfigChange(cfg)
		}
	}
}

func (p *ShadowPool) updateHealth(result HealthResult) {
	if result.Error() != nil {
		return
	}
	next := make(map[string]*BackendHealth)
	for backendID, bh := range result.Backends() {
		if bh == nil || !bh.Healthy || !bh.SupportRedirection {
			continue
		}
		copied := *bh
		next[backendID] = &copied
	}
	p.mu.Lock()
	p.backends = next
	for id, cnt := range p.activeConns {
		if cnt <= 0 {
			if _, ok := next[id]; !ok {
				delete(p.activeConns, id)
			}
		}
	}
	p.mu.Unlock()
}

func (p *ShadowPool) onConfigChange(cfg *config.Config) {
	if cfg == nil {
		return
	}
	p.mu.Lock()
	changed := p.lastEnabled != cfg.Shadow.Enabled || !slices.Equal(p.lastStatic, cfg.Shadow.Backends)
	p.lastEnabled = cfg.Shadow.Enabled
	p.lastStatic = slices.Clone(cfg.Shadow.Backends)
	if !cfg.Shadow.Enabled {
		clear(p.backends)
	}
	ob := p.observer
	p.mu.Unlock()

	if changed && ob != nil {
		ob.Refresh()
	}
}

func (p *ShadowPool) isEnabled() bool {
	if p.cfgGetter == nil {
		return true
	}
	cfg := p.cfgGetter.GetConfig()
	return cfg != nil && cfg.Shadow.Enabled
}

// Acquire picks a healthy, redirection-capable shadow backend, preferring same-AZ
// (Local) backends and then the lowest active shadow connection count.
func (p *ShadowPool) Acquire() (ShadowBackend, bool) {
	if !p.isEnabled() {
		return ShadowBackend{}, false
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	if len(p.backends) == 0 {
		return ShadowBackend{}, false
	}

	// Collect candidate IDs in deterministic order before scoring.
	hasLocal := false
	for _, bh := range p.backends {
		if bh.Local {
			hasLocal = true
			break
		}
	}

	candidates := make([]string, 0, len(p.backends))
	minActive := -1
	for id, bh := range p.backends {
		if hasLocal && !bh.Local {
			continue
		}
		active := p.activeConns[id]
		if minActive < 0 || active < minActive {
			minActive = active
			candidates = candidates[:0]
			candidates = append(candidates, id)
		} else if active == minActive {
			candidates = append(candidates, id)
		}
	}
	if len(candidates) == 0 {
		return ShadowBackend{}, false
	}
	sort.Strings(candidates)
	chosenID := candidates[int(p.rrCursor%uint64(len(candidates)))]
	p.rrCursor++
	p.activeConns[chosenID]++

	bh := p.backends[chosenID]
	return ShadowBackend{
		BackendID:          chosenID,
		Addr:               bh.Addr,
		ClusterName:        bh.ClusterName,
		ServerVersion:      bh.ServerVersion,
		Local:              bh.Local,
		SupportRedirection: bh.SupportRedirection,
	}, true
}

// Release decrements the active shadow connection count for backendID.
func (p *ShadowPool) Release(backendID string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if cnt := p.activeConns[backendID]; cnt > 1 {
		p.activeConns[backendID] = cnt - 1
	} else {
		delete(p.activeConns, backendID)
	}
}

// HealthyCount returns the number of healthy, redirection-capable shadow backends.
func (p *ShadowPool) HealthyCount() int {
	if !p.isEnabled() {
		return 0
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.backends)
}

// Snapshot returns a sorted snapshot of all healthy, redirection-capable shadow backends.
func (p *ShadowPool) Snapshot() []ShadowBackend {
	if !p.isEnabled() {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	ids := make([]string, 0, len(p.backends))
	for id := range p.backends {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	out := make([]ShadowBackend, 0, len(ids))
	for _, id := range ids {
		bh := p.backends[id]
		out = append(out, ShadowBackend{
			BackendID:          id,
			Addr:               bh.Addr,
			ClusterName:        bh.ClusterName,
			ServerVersion:      bh.ServerVersion,
			Local:              bh.Local,
			SupportRedirection: bh.SupportRedirection,
		})
	}
	return out
}

func (p *ShadowPool) Close() {
	p.mu.Lock()
	cancel := p.cancelFunc
	ob := p.observer
	p.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if ob != nil {
		ob.Unsubscribe(shadowPoolSubscriberName)
	}
	p.wg.Wait()
}
