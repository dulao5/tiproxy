// Copyright 2026 PingCAP, Inc.
// SPDX-License-Identifier: Apache-2.0

package observer

import (
	"context"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/pingcap/tiproxy/lib/config"
	"github.com/pingcap/tiproxy/lib/util/logger"
	"github.com/pingcap/tiproxy/pkg/manager/infosync"
	"github.com/stretchr/testify/require"
)

type stubConfigGetter struct {
	mu  sync.RWMutex
	cfg *config.Config
}

func (g *stubConfigGetter) GetConfig() *config.Config {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.cfg.Clone()
}

func (g *stubConfigGetter) SetConfig(cfg *config.Config) {
	g.mu.Lock()
	g.cfg = cfg.Clone()
	g.mu.Unlock()
}

type stubBackendObserver struct {
	mu          sync.Mutex
	ch          chan HealthResult
	refreshCnt  int
	unsubCalled bool
}

func newStubBackendObserver() *stubBackendObserver {
	return &stubBackendObserver{
		ch: make(chan HealthResult, 4),
	}
}

func (o *stubBackendObserver) Start(context.Context) {}

func (o *stubBackendObserver) Subscribe(string) <-chan HealthResult {
	return o.ch
}

func (o *stubBackendObserver) Unsubscribe(string) {
	o.mu.Lock()
	o.unsubCalled = true
	o.mu.Unlock()
}

func (o *stubBackendObserver) Refresh() {
	o.mu.Lock()
	o.refreshCnt++
	o.mu.Unlock()
}

func (o *stubBackendObserver) RefreshCount() int {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.refreshCnt
}

func (o *stubBackendObserver) Close() {}

func TestPDFetcherExcludesReadOnly(t *testing.T) {
	tpFetcher := newMockTpFetcher(t)
	lg, _ := logger.CreateLoggerForTest(t)
	pf := NewPDFetcher(tpFetcher, lg, newHealthCheckConfigForTest())

	// Mixed primary + read-only (label, mixed-case/whitespace label, and /topology/tidb-rs/ prefix).
	tpFetcher.infos = map[string]*infosync.TiDBTopologyInfo{
		"10.0.0.1:4000": {
			Addr:       "10.0.0.1:4000",
			IP:         "10.0.0.1",
			StatusPort: 10080,
			Labels:     map[string]string{"zone": "az1"},
		},
		"10.0.0.2:4000": {
			Addr:       "10.0.0.2:4000",
			IP:         "10.0.0.2",
			StatusPort: 10080,
			Labels:     map[string]string{"role": "read-only"},
		},
		"10.0.0.3:4000": {
			Addr:       "10.0.0.3:4000",
			IP:         "10.0.0.3",
			StatusPort: 10080,
			Labels:     map[string]string{"role": " Read-Only "},
		},
		"10.0.0.4:4000": {
			Addr:               "10.0.0.4:4000",
			IP:                 "10.0.0.4",
			StatusPort:         10080,
			FromReadOnlyPrefix: true,
		},
	}

	got, err := pf.GetBackendList(context.Background())
	require.NoError(t, err)
	require.Len(t, got, 1)
	require.Contains(t, got, "10.0.0.1:4000")
	require.NotContains(t, got, "10.0.0.2:4000")
	require.NotContains(t, got, "10.0.0.3:4000")
	require.NotContains(t, got, "10.0.0.4:4000")

	// When only read-only nodes exist, primary pool must be empty (0 write leakage).
	delete(tpFetcher.infos, "10.0.0.1:4000")
	got, err = pf.GetBackendList(context.Background())
	require.NoError(t, err)
	require.Empty(t, got)
}

func TestShadowFetcherDynamicAndStatic(t *testing.T) {
	tpFetcher := newMockTpFetcher(t)
	tpFetcher.hasClusters = true
	tpFetcher.infos = map[string]*infosync.TiDBTopologyInfo{
		"10.0.0.1:4000": {
			Addr:       "10.0.0.1:4000",
			IP:         "10.0.0.1",
			StatusPort: 10080,
			Labels:     map[string]string{"zone": "az1"},
		},
		"10.0.0.2:4000": {
			Addr:       "10.0.0.2:4000",
			IP:         "10.0.0.2",
			StatusPort: 10080,
			Labels:     map[string]string{"role": "read-only", "zone": "az1"},
		},
		"10.0.0.3:4000": {
			Addr:               "10.0.0.3:4000",
			IP:                 "10.0.0.3",
			StatusPort:         10080,
			FromReadOnlyPrefix: true,
		},
	}

	cfg := config.NewConfig()
	cfg.Shadow.Enabled = false
	cfg.Shadow.Backends = []string{"127.0.0.1:27001"}
	cfgGetter := &stubConfigGetter{cfg: cfg}
	lg, _ := logger.CreateLoggerForTest(t)
	sf := NewShadowFetcher(tpFetcher, cfgGetter, lg)

	// Disabled -> empty list, no unnecessary health checks.
	got, err := sf.GetBackendList(context.Background())
	require.NoError(t, err)
	require.Empty(t, got)

	// Enabled -> only read-only dynamic backends + deduplicated static backends.
	cfg.Shadow.Enabled = true
	cfg.Shadow.Backends = []string{"10.0.0.2:4000", "127.0.0.1:27001"}
	cfgGetter.SetConfig(cfg)

	got, err = sf.GetBackendList(context.Background())
	require.NoError(t, err)
	require.Len(t, got, 3)
	require.NotContains(t, got, "10.0.0.1:4000")

	require.Contains(t, got, "10.0.0.2:4000")
	require.True(t, got["10.0.0.2:4000"].ReadOnly)
	// Dynamic entry wins over duplicate static entry so StatusPort/IP are kept.
	require.Equal(t, uint(10080), got["10.0.0.2:4000"].StatusPort)

	require.Contains(t, got, "10.0.0.3:4000")
	require.True(t, got["10.0.0.3:4000"].ReadOnly)

	require.Contains(t, got, "127.0.0.1:27001")
	require.True(t, got["127.0.0.1:27001"].ReadOnly)
	require.Empty(t, got["127.0.0.1:27001"].IP)
}

func TestShadowHealthCheckFailClosedSigningCert(t *testing.T) {
	lg, _ := logger.CreateLoggerForTest(t)
	hcCfg := newHealthCheckConfigForTest()
	hc := NewShadowHealthCheckWithNetwork(nil, hcCfg, lg)
	backend, info := newBackendServer(t)
	defer backend.close()
	backend.setServerVersion("8.5.8-tidb-rs")

	// Empty session-token-signing-cert -> healthy but SupportRedirection=false.
	backend.setHasSigningCert(false)
	bh := hc.Check(context.Background(), info, nil)
	require.True(t, bh.Healthy)
	require.False(t, bh.SupportRedirection)

	// Missing /config (404) -> fail-closed SupportRedirection=false and retries promptly.
	backend.mockHttpHandler.setConfigStatus(http.StatusNotFound)
	bh.lastCheckSigningCertTime = time.Time{}
	bh = hc.Check(context.Background(), info, bh)
	require.True(t, bh.Healthy)
	require.False(t, bh.SupportRedirection)
	require.True(t, bh.lastCheckSigningCertTime.IsZero())

	// Once /config returns 200 with signing cert -> immediately recovers on next check.
	backend.mockHttpHandler.setConfigStatus(http.StatusOK)
	backend.setHasSigningCert(true)
	bh = hc.Check(context.Background(), info, bh)
	require.True(t, bh.Healthy)
	require.True(t, bh.SupportRedirection)

	// Status port returning 500 -> unhealthy immediately.
	backend.setHTTPResp(false)
	bh = hc.Check(context.Background(), info, bh)
	require.False(t, bh.Healthy)

	// Static backend (no IP / status port) -> SQL port check only, SupportRedirection=true.
	staticInfo := &BackendInfo{Addr: info.Addr, ReadOnly: true}
	bh = hc.Check(context.Background(), staticInfo, nil)
	require.True(t, bh.Healthy)
	require.True(t, bh.SupportRedirection)
}

func TestShadowPoolSelectionAndReload(t *testing.T) {
	lg, _ := logger.CreateLoggerForTest(t)
	cfg := config.NewConfig()
	cfg.Shadow.Enabled = true
	cfgGetter := &stubConfigGetter{cfg: cfg}
	cfgCh := make(chan *config.Config, 2)
	ob := newStubBackendObserver()

	pool := NewShadowPool(lg)
	pool.Init(context.Background(), ob, cfgGetter, cfgCh)
	defer pool.Close()

	// Empty initially.
	_, ok := pool.Acquire()
	require.False(t, ok)

	ob.ch <- NewHealthResult(map[string]*BackendHealth{
		"ro-local-1": {
			BackendInfo:        BackendInfo{Addr: "10.0.0.2:4000", ReadOnly: true},
			Healthy:            true,
			SupportRedirection: true,
			Local:              true,
		},
		"ro-local-2": {
			BackendInfo:        BackendInfo{Addr: "10.0.0.3:4000", ReadOnly: true},
			Healthy:            true,
			SupportRedirection: true,
			Local:              true,
		},
		"ro-remote": {
			BackendInfo:        BackendInfo{Addr: "10.0.1.2:4000", ReadOnly: true},
			Healthy:            true,
			SupportRedirection: true,
			Local:              false,
		},
		"ro-nocert": {
			BackendInfo:        BackendInfo{Addr: "10.0.0.4:4000", ReadOnly: true},
			Healthy:            true,
			SupportRedirection: false,
			Local:              true,
		},
		"ro-down": {
			BackendInfo:        BackendInfo{Addr: "10.0.0.5:4000", ReadOnly: true},
			Healthy:            false,
			SupportRedirection: true,
			Local:              true,
		},
	}, nil)

	require.Eventually(t, func() bool {
		return pool.HealthyCount() == 3
	}, 2*time.Second, 10*time.Millisecond)

	// Prefer Local backends and balance by minimum active connections.
	b1, ok := pool.Acquire()
	require.True(t, ok)
	require.True(t, b1.Local)

	b2, ok := pool.Acquire()
	require.True(t, ok)
	require.True(t, b2.Local)
	require.NotEqual(t, b1.BackendID, b2.BackendID)

	// Release b1 -> b1 now has 0 active while b2 has 1 -> next Acquire picks b1.
	pool.Release(b1.BackendID)
	b3, ok := pool.Acquire()
	require.True(t, ok)
	require.Equal(t, b1.BackendID, b3.BackendID)

	// Remove local backends -> falls back to healthy remote backend.
	ob.ch <- NewHealthResult(map[string]*BackendHealth{
		"ro-remote": {
			BackendInfo:        BackendInfo{Addr: "10.0.1.2:4000", ReadOnly: true},
			Healthy:            true,
			SupportRedirection: true,
			Local:              false,
		},
	}, nil)
	require.Eventually(t, func() bool {
		return pool.HealthyCount() == 1
	}, 2*time.Second, 10*time.Millisecond)

	b4, ok := pool.Acquire()
	require.True(t, ok)
	require.Equal(t, "ro-remote", b4.BackendID)

	// Disable shadow via config reload -> clears pool and triggers observer refresh.
	disabledCfg := cfg.Clone()
	disabledCfg.Shadow.Enabled = false
	cfgGetter.SetConfig(disabledCfg)
	cfgCh <- disabledCfg

	require.Eventually(t, func() bool {
		return ob.RefreshCount() >= 1 && pool.HealthyCount() == 0
	}, 2*time.Second, 10*time.Millisecond)
	_, ok = pool.Acquire()
	require.False(t, ok)
}
