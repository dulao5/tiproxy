// Copyright 2026 PingCAP, Inc.
// SPDX-License-Identifier: Apache-2.0

package router

import (
	"testing"

	"github.com/pingcap/tiproxy/pkg/balance/observer"
	"github.com/stretchr/testify/require"
)

// TestPrimaryRouterIsolatesReadOnlyBackends verifies the P0 isolation invariant:
// even without balance.label-name configured, read-only backends (role=read-only
// or /topology/tidb-rs/) never enter primary routing, and when only read-only
// backends exist, routing fails with ErrNoBackend.
func TestPrimaryRouterIsolatesReadOnlyBackends(t *testing.T) {
	tester := newRouterTester(t, nil)

	// Only read-only backends exist -> 0 primary backends -> ErrNoBackend.
	tester.backends["tidb-rs-label"] = &observer.BackendHealth{
		BackendInfo: observer.BackendInfo{
			Addr:   "10.0.0.2:4000",
			Labels: map[string]string{"role": "read-only"},
		},
		Healthy:            true,
		SupportRedirection: true,
	}
	tester.backends["tidb-rs-prefix"] = &observer.BackendHealth{
		BackendInfo: observer.BackendInfo{
			Addr:     "10.0.0.3:4000",
			ReadOnly: true,
		},
		Healthy:            true,
		SupportRedirection: true,
	}
	tester.notifyHealth()

	require.Equal(t, 0, tester.router.HealthyBackendCount())
	selector := tester.router.GetBackendSelector(ClientInfo{})
	_, err := selector.Next()
	require.ErrorIs(t, err, ErrNoBackend)

	// Add one primary backend alongside read-only backends -> routes 100% to primary.
	tester.backends["tidb-go-1"] = &observer.BackendHealth{
		BackendInfo: observer.BackendInfo{
			Addr:   "10.0.0.1:4000",
			Labels: map[string]string{"zone": "az1"},
		},
		Healthy:            true,
		SupportRedirection: true,
	}
	tester.notifyHealth()

	require.Equal(t, 1, tester.router.HealthyBackendCount())
	for range 5 {
		sel := tester.router.GetBackendSelector(ClientInfo{})
		be, err := sel.Next()
		require.NoError(t, err)
		require.Equal(t, "10.0.0.1:4000", be.Addr())
		sel.Finish(nil, false)
	}

	// If a backend dynamically acquires role=read-only, it is dropped from primary routing.
	tester.backends["tidb-go-1"].Labels = map[string]string{"role": "read-only"}
	tester.notifyHealth()

	require.Equal(t, 0, tester.router.HealthyBackendCount())
	sel := tester.router.GetBackendSelector(ClientInfo{})
	_, err = sel.Next()
	require.ErrorIs(t, err, ErrNoBackend)
}
