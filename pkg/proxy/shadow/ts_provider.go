// Copyright 2026 PingCAP, Inc.
// SPDX-License-Identifier: Apache-2.0

package shadow

import (
	"context"
	"encoding/json"
	"math"
	"time"
)

// TsSource labels aligned with tidb-rs ShadowTsSource.
const (
	TsSourceLastQueryInfo = "last_query_info"
	TsSourceUnpinnedFresh = "unpinned_fresh"
	TsSourcePdInjected    = "pd_injected"

	SQLSelectLastQueryInfo = "SELECT @@tidb_last_query_info"
)

// StmtExecMeta holds per-statement execution context passed to ShadowReadTsProvider.
type StmtExecMeta struct {
	IsError                bool
	IsExplain              bool
	WarningCount           uint16
	HasCalcFoundRows       bool
	InExplicitTxn          bool
	IsReadCommitted        bool
	IsolationUnknown       bool
	HasSnapshotOrStaleRead bool
	StaleReadUnknown       bool
	CachedTxnTS            uint64
	IsSingleTablePointEq   bool
	KnownMaxTSTemplate     bool

	// QueryLastQueryInfo executes `SELECT @@tidb_last_query_info` on the primary
	// connection and returns the raw JSON string.
	QueryLastQueryInfo func(ctx context.Context) (string, error)

	// Outputs populated by AfterPrimaryExec so the caller can update connection caches.
	ObservedMaxTS    bool
	ObservedPinnedTS uint64
}

// ReadTsResult describes the resolved read timestamp for a shadowed statement.
type ReadTsResult struct {
	ReadTS     uint64
	Pinned     bool
	TsSource   string
	SkipReason string
}

// ShadowReadTsProvider abstracts Phase 1 (last_query_info), Phase 1' (unpinned_fresh),
// and Phase 2 (pd_injected) read timestamp acquisition.
type ShadowReadTsProvider interface {
	BeforePrimaryExec(ctx context.Context, meta *StmtExecMeta) (rewrittenSQL []byte, preTS uint64, err error)
	AfterPrimaryExec(ctx context.Context, meta *StmtExecMeta, preTS uint64) ReadTsResult
}

type lastQueryInfoJSON struct {
	TxnScope    string `json:"txn_scope"`
	StartTS     uint64 `json:"start_ts"`
	ForUpdateTS uint64 `json:"for_update_ts"`
	Error       string `json:"error"`
}

// LastQueryInfoTsProvider implements Phase 1 post-execution TS extraction from
// stock Go TiDB v8.5.8 via `SELECT @@tidb_last_query_info`.
type LastQueryInfoTsProvider struct {
	SafeLastStmtState bool
	SkipPkUkPointGet  bool
	Stats             *Stats
}

func (p *LastQueryInfoTsProvider) BeforePrimaryExec(_ context.Context, _ *StmtExecMeta) ([]byte, uint64, error) {
	return nil, 0, nil
}

func (p *LastQueryInfoTsProvider) AfterPrimaryExec(ctx context.Context, meta *StmtExecMeta, _ uint64) ReadTsResult {
	if meta == nil {
		return ReadTsResult{SkipReason: SkipReasonPrimaryConnError}
	}

	// Never run `SELECT @@tidb_last_query_info` after a MySQL ERR response:
	// ERR packets carry no warning_count, and a subsequent SELECT would overwrite
	// Go TiDB's StmtCtx and clear SHOW ERRORS / @@error_count. Compare ERR results
	// unpinned (tidb-rs checks error code/state/message parity as both_error).
	if meta.IsError {
		return ReadTsResult{
			ReadTS:   math.MaxUint64,
			Pinned:   false,
			TsSource: TsSourceLastQueryInfo,
		}
	}

	// EXPLAIN (non-ANALYZE) does not execute KV reads and does not update Go's
	// LastQueryInfo; never query @@tidb_last_query_info or cache a stale TSO from it.
	if meta.IsExplain {
		return ReadTsResult{
			ReadTS:   0,
			Pinned:   true,
			TsSource: TsSourceLastQueryInfo,
		}
	}

	// Preserve SHOW WARNINGS / SHOW ERRORS when the primary query produced warnings,
	// and skip SQL_CALC_FOUND_ROWS queries under safe-last-stmt-state.
	if p.SafeLastStmtState {
		if meta.WarningCount > 0 {
			return ReadTsResult{SkipReason: SkipReasonPreserveWarnings}
		}
		if meta.HasCalcFoundRows {
			return ReadTsResult{SkipReason: SkipReasonCalcFoundRows}
		}
	}

	// S3/S4 option (a): for autocommit single-table equality point gets already
	// confirmed to hit Go's MaxTS path (and with no active/unknown snapshot/staleness var),
	// skip the extra @@tidb_last_query_info RTT.
	if p.SkipPkUkPointGet && !meta.InExplicitTxn && !meta.HasSnapshotOrStaleRead && !meta.StaleReadUnknown && meta.IsSingleTablePointEq && meta.KnownMaxTSTemplate {
		return ReadTsResult{
			ReadTS:   math.MaxUint64,
			Pinned:   false,
			TsSource: TsSourceLastQueryInfo,
		}
	}

	// Explicit REPEATABLE READ transaction (when isolation is known RR and no
	// snapshot/staleness override is active or unknown): reuse the cached transaction
	// start_ts captured on the first successful read in this transaction (0 extra RTTs).
	if meta.InExplicitTxn && !meta.IsReadCommitted && !meta.IsolationUnknown && !meta.HasSnapshotOrStaleRead && !meta.StaleReadUnknown && meta.CachedTxnTS > 0 {
		return ReadTsResult{
			ReadTS:   meta.CachedTxnTS,
			Pinned:   true,
			TsSource: TsSourceLastQueryInfo,
		}
	}

	if meta.QueryLastQueryInfo == nil {
		return ReadTsResult{SkipReason: SkipReasonPrimaryConnError}
	}

	start := time.Now()
	raw, err := meta.QueryLastQueryInfo(ctx)
	if p.Stats != nil {
		p.Stats.ObserveTsFetch(time.Since(start))
	}
	if err != nil {
		return ReadTsResult{SkipReason: SkipReasonPrimaryConnError}
	}

	var info lastQueryInfoJSON
	if err := json.Unmarshal([]byte(raw), &info); err != nil {
		return ReadTsResult{SkipReason: SkipReasonPrimaryConnError}
	}

	// Effective snapshot TS:
	// - When tidb_snapshot / stale read is active, Go reads at SnapshotTS (start_ts),
	//   even under READ COMMITTED.
	// - Non-KV queries (SELECT 1 / TableDual): start_ts == 0, for_update_ts == 0 -> 0.
	// - Autocommit PK/UK MaxTS point gets: start_ts == MaxUint64, for_update_ts == MaxUint64 -> MaxUint64.
	// - Explicit RR: start_ts == for_update_ts > 0.
	// - Explicit RC: for_update_ts advances per statement (>= start_ts).
	var effectiveTS uint64
	if meta.HasSnapshotOrStaleRead && info.StartTS > 0 {
		effectiveTS = info.StartTS
	} else {
		effectiveTS = max(info.StartTS, info.ForUpdateTS)
	}

	// Stock Go TiDB v8.5.8 executes autocommit PK/UK PointGet queries at MaxTS
	// (math.MaxUint64) without allocating a PD TSO. On the PointGet short path
	// (ExecStmt.PointGet, used heavily by prepared statements), Go also skips
	// activating TxnCtx, so @@tidb_last_query_info reports start_ts=0, for_update_ts=0
	// even though TiKV was read at MaxUint64. Treat both MaxUint64 and that zero-TS
	// autocommit single-table point-equality case as unpinned MaxTS rather than a
	// non-KV zero-TS query (which would trigger mismatch_plan_kv_under_zero_ts).
	// Note: this keys on AST shape (IsSingleTablePointEq) rather than Go's physical plan,
	// so a point-eq folded to TableDual or a memory table compares as unpinned MaxTS
	// instead of zero-TS; results are still compared and no difference is masked.
	if effectiveTS == math.MaxUint64 || (effectiveTS == 0 && !meta.InExplicitTxn && !meta.HasSnapshotOrStaleRead && !meta.StaleReadUnknown && meta.IsSingleTablePointEq) {
		meta.ObservedMaxTS = true
		return ReadTsResult{
			ReadTS:   math.MaxUint64,
			Pinned:   false,
			TsSource: TsSourceLastQueryInfo,
		}
	}
	if effectiveTS == 0 {
		return ReadTsResult{
			ReadTS:   0,
			Pinned:   true,
			TsSource: TsSourceLastQueryInfo,
		}
	}
	if effectiveTS >= uint64(math.MaxInt64) {
		// Reserved invalid range [MaxInt64, MaxUint64): never send to tidb-rs.
		return ReadTsResult{SkipReason: SkipReasonPrimaryConnError}
	}

	meta.ObservedPinnedTS = effectiveTS
	return ReadTsResult{
		ReadTS:   effectiveTS,
		Pinned:   true,
		TsSource: TsSourceLastQueryInfo,
	}
}

// UnpinnedFreshTsProvider implements Phase 1' (`ts-mode = "unpinned_fresh"`):
// zero extra primary round trips and zero session-state mutation.
type UnpinnedFreshTsProvider struct{}

func (UnpinnedFreshTsProvider) BeforePrimaryExec(_ context.Context, _ *StmtExecMeta) ([]byte, uint64, error) {
	return nil, 0, nil
}

func (UnpinnedFreshTsProvider) AfterPrimaryExec(_ context.Context, _ *StmtExecMeta, _ uint64) ReadTsResult {
	return ReadTsResult{
		ReadTS:   math.MaxUint64,
		Pinned:   false,
		TsSource: TsSourceUnpinnedFresh,
	}
}
