// Copyright 2026 PingCAP, Inc.
// SPDX-License-Identifier: Apache-2.0

package shadow

import (
	"sync"
	"sync/atomic"
	"time"

	"github.com/pingcap/tiproxy/pkg/metrics"
)

// Action label values for tiproxy_shadow_requests_total.
const (
	ActionShadowed    = "shadowed"
	ActionStateSynced = "state_synced"
	ActionExcluded    = "excluded"
	ActionPinned      = "pinned"
)

// Skip reason label values for tiproxy_shadow_skipped_total.
const (
	SkipReasonWrite            = "write"
	SkipReasonExplicitTxn      = "explicit_txn"
	SkipReasonDirtyTxn         = "dirty_txn"
	SkipReasonSideEffectFunc   = "side_effect_func"
	SkipReasonSystemTable      = "system_table"
	SkipReasonMultiStmt        = "multi_stmt"
	SkipReasonUnsupportedCmd   = "unsupported_cmd"
	SkipReasonParseError       = "parse_error"
	SkipReasonEmpty            = "empty"
	SkipReasonPreserveWarnings = "preserve_warnings"
	SkipReasonCalcFoundRows    = "calc_found_rows"
	SkipReasonStreamingLarge   = "streaming_large"
	SkipReasonCursorOrLongData = "cursor_or_long_data"
	SkipReasonSampledOut       = "sampled_out"
	SkipReasonPinnedSession    = "pinned_session"
	SkipReasonPrimaryConnError = "primary_conn_error"
	SkipReasonUnpreparedStmt   = "unprepared_stmt"
	SkipReasonBlockedPrepared  = "blocked_prepared"
)

// Drop reason label values for tiproxy_shadow_dropped_total.
const (
	DropReasonQueueFull   = "queue_full"
	DropReasonGlobalLimit = "global_limit"
	DropReasonNoBackend   = "no_backend"
	DropReasonStaleAge    = "stale_age"
	DropReasonSyncFailed  = "sync_failed"
	DropReasonExecError   = "exec_error"
)

// Resync result label values for tiproxy_shadow_resync_total.
const (
	ResyncResultOK              = "ok"
	ResyncResultFailed          = "failed"
	ResyncResultSkipped8146     = "skipped_8146"
	ResyncResultSkippedBindings = "skipped_bindings"
)

// StatsSnapshot is a JSON-serializable view of per-category shadow coverage counters.
type StatsSnapshot struct {
	Shadowed               uint64            `json:"shadowed"`
	StateSynced            uint64            `json:"state_synced"`
	Pinned                 uint64            `json:"pinned"`
	SkippedWrite           uint64            `json:"skipped_write"`
	SkippedExplicitTxn     uint64            `json:"skipped_explicit_txn"`
	SkippedDirtyTxn        uint64            `json:"skipped_dirty_txn"`
	SkippedSideEffectFunc  uint64            `json:"skipped_side_effect_func"`
	SkippedSystemTable     uint64            `json:"skipped_system_table"`
	SkippedPreserveWarning uint64            `json:"skipped_preserve_warnings"`
	SkippedOther           uint64            `json:"skipped_other"`
	DroppedBackpressure    uint64            `json:"dropped_backpressure"`
	DroppedNoBackend       uint64            `json:"dropped_no_backend"`
	DroppedOther           uint64            `json:"dropped_other"`
	ResyncOK               uint64            `json:"resync_ok"`
	ResyncSkipped          uint64            `json:"resync_skipped"`
	ResyncFailed           uint64            `json:"resync_failed"`
	SkippedByReason        map[string]uint64 `json:"skipped_by_reason"`
	DroppedByReason        map[string]uint64 `json:"dropped_by_reason"`
}

// Stats tracks per-category shadow coverage counters in memory (for the HTTP
// status API) while mirroring every increment to Prometheus metrics.
type Stats struct {
	shadowed      atomic.Uint64
	stateSynced   atomic.Uint64
	pinned        atomic.Uint64
	resyncOK      atomic.Uint64
	resyncSkipped atomic.Uint64
	resyncFail    atomic.Uint64

	mu      sync.RWMutex
	skipped map[string]uint64
	dropped map[string]uint64
}

func NewStats() *Stats {
	return &Stats{
		skipped: make(map[string]uint64),
		dropped: make(map[string]uint64),
	}
}

func (s *Stats) RecordRequest(cmd, action string) {
	metrics.ShadowRequestsCounter.WithLabelValues(cmd, action).Inc()
	switch action {
	case ActionShadowed:
		s.shadowed.Add(1)
	case ActionStateSynced:
		s.stateSynced.Add(1)
	case ActionPinned:
		s.pinned.Add(1)
	}
}

func (s *Stats) RecordSkip(cmd, reason string) {
	metrics.ShadowRequestsCounter.WithLabelValues(cmd, ActionExcluded).Inc()
	metrics.ShadowSkippedCounter.WithLabelValues(reason).Inc()
	s.mu.Lock()
	s.skipped[reason]++
	s.mu.Unlock()
}

func (s *Stats) RecordDrop(reason string) {
	metrics.ShadowDroppedCounter.WithLabelValues(reason).Inc()
	s.mu.Lock()
	s.dropped[reason]++
	s.mu.Unlock()
}

func (s *Stats) RecordResync(result string) {
	metrics.ShadowResyncCounter.WithLabelValues(result).Inc()
	switch result {
	case ResyncResultOK:
		s.resyncOK.Add(1)
	case ResyncResultSkipped8146, ResyncResultSkippedBindings:
		s.resyncSkipped.Add(1)
	default:
		s.resyncFail.Add(1)
	}
}

func (s *Stats) ObserveTsFetch(d time.Duration) {
	metrics.ShadowTsFetchDurationHistogram.Observe(d.Seconds())
}

func (s *Stats) Snapshot() StatsSnapshot {
	snap := StatsSnapshot{
		Shadowed:        s.shadowed.Load(),
		StateSynced:     s.stateSynced.Load(),
		Pinned:          s.pinned.Load(),
		ResyncOK:        s.resyncOK.Load(),
		ResyncSkipped:   s.resyncSkipped.Load(),
		ResyncFailed:    s.resyncFail.Load(),
		SkippedByReason: make(map[string]uint64),
		DroppedByReason: make(map[string]uint64),
	}

	s.mu.RLock()
	for reason, cnt := range s.skipped {
		snap.SkippedByReason[reason] = cnt
		switch reason {
		case SkipReasonWrite:
			snap.SkippedWrite += cnt
		case SkipReasonExplicitTxn:
			snap.SkippedExplicitTxn += cnt
		case SkipReasonDirtyTxn:
			snap.SkippedDirtyTxn += cnt
		case SkipReasonSideEffectFunc:
			snap.SkippedSideEffectFunc += cnt
		case SkipReasonSystemTable:
			snap.SkippedSystemTable += cnt
		case SkipReasonPreserveWarnings:
			snap.SkippedPreserveWarning += cnt
		default:
			snap.SkippedOther += cnt
		}
	}
	for reason, cnt := range s.dropped {
		snap.DroppedByReason[reason] = cnt
		switch reason {
		case DropReasonQueueFull, DropReasonGlobalLimit, DropReasonStaleAge:
			snap.DroppedBackpressure += cnt
		case DropReasonNoBackend:
			snap.DroppedNoBackend += cnt
		default:
			snap.DroppedOther += cnt
		}
	}
	s.mu.RUnlock()

	return snap
}
