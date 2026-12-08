// Copyright 2026 PingCAP, Inc.
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/pingcap/tiproxy/pkg/balance/observer"
	"github.com/pingcap/tiproxy/pkg/proxy/backend"
	"github.com/pingcap/tiproxy/pkg/proxy/shadow"
	"github.com/stretchr/testify/require"
)

type mockShadowStatusProvider struct {
	snap backend.ShadowStatusSnapshot
}

func (m *mockShadowStatusProvider) StatusSnapshot() backend.ShadowStatusSnapshot {
	return m.snap
}

func TestShadowStatusAPI(t *testing.T) {
	stats := shadow.NewStats()
	stats.RecordRequest("query", shadow.ActionShadowed)
	stats.RecordSkip("query", shadow.SkipReasonWrite)
	stats.RecordSkip("query", shadow.SkipReasonExplicitTxn)
	stats.RecordSkip("query", shadow.SkipReasonSideEffectFunc)
	stats.RecordDrop(shadow.DropReasonQueueFull)

	provider := &mockShadowStatusProvider{
		snap: backend.ShadowStatusSnapshot{
			Enabled:         true,
			TsMode:          "last_query_info",
			HealthyBackends: 1,
			Backends: []observer.ShadowBackend{
				{BackendID: "127.0.0.1:27001", Addr: "127.0.0.1:27001", Local: true, SupportRedirection: true},
			},
			Counters: stats.Snapshot(),
		},
	}

	server, doHTTP := createServer(t)
	server.mgr.Shadow = provider

	doHTTP(t, http.MethodGet, "/api/shadow/status", httpOpts{}, func(t *testing.T, r *http.Response) {
		require.Equal(t, http.StatusOK, r.StatusCode)
		var got backend.ShadowStatusSnapshot
		require.NoError(t, json.NewDecoder(r.Body).Decode(&got))
		require.True(t, got.Enabled)
		require.Equal(t, "last_query_info", got.TsMode)
		require.Equal(t, 1, got.HealthyBackends)
		require.Equal(t, uint64(1), got.Counters.Shadowed)
		require.Equal(t, uint64(1), got.Counters.SkippedWrite)
		require.Equal(t, uint64(1), got.Counters.SkippedExplicitTxn)
		require.Equal(t, uint64(1), got.Counters.SkippedSideEffectFunc)
		require.Equal(t, uint64(1), got.Counters.DroppedBackpressure)
	})
}
