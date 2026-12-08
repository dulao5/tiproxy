// Copyright 2026 PingCAP, Inc.
// SPDX-License-Identifier: Apache-2.0

package shadow

import (
	"context"
	"math"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestLastQueryInfoTsProvider(t *testing.T) {
	ctx := context.Background()
	stats := NewStats()
	p := &LastQueryInfoTsProvider{
		SafeLastStmtState: true,
		SkipPkUkPointGet:  true,
		Stats:             stats,
	}

	t.Run("preserve warnings skips query", func(t *testing.T) {
		called := false
		meta := &StmtExecMeta{
			WarningCount: 1,
			QueryLastQueryInfo: func(context.Context) (string, error) {
				called = true
				return "", nil
			},
		}
		res := p.AfterPrimaryExec(ctx, meta, 0)
		require.False(t, called)
		require.Equal(t, SkipReasonPreserveWarnings, res.SkipReason)
	})

	t.Run("sql_calc_found_rows skips query", func(t *testing.T) {
		called := false
		meta := &StmtExecMeta{
			HasCalcFoundRows: true,
			QueryLastQueryInfo: func(context.Context) (string, error) {
				called = true
				return "", nil
			},
		}
		res := p.AfterPrimaryExec(ctx, meta, 0)
		require.False(t, called)
		require.Equal(t, SkipReasonCalcFoundRows, res.SkipReason)
	})

	t.Run("known MaxTS point-get skips RTT", func(t *testing.T) {
		called := false
		meta := &StmtExecMeta{
			IsSingleTablePointEq: true,
			KnownMaxTSTemplate:   true,
			QueryLastQueryInfo: func(context.Context) (string, error) {
				called = true
				return "", nil
			},
		}
		res := p.AfterPrimaryExec(ctx, meta, 0)
		require.False(t, called)
		require.Empty(t, res.SkipReason)
		require.Equal(t, uint64(math.MaxUint64), res.ReadTS)
		require.False(t, res.Pinned)
		require.Equal(t, TsSourceLastQueryInfo, res.TsSource)
	})

	t.Run("first MaxTS observation marks ObservedMaxTS", func(t *testing.T) {
		meta := &StmtExecMeta{
			IsSingleTablePointEq: true,
			QueryLastQueryInfo: func(context.Context) (string, error) {
				return `{"txn_scope":"global","start_ts":18446744073709551615,"for_update_ts":18446744073709551615,"ru_consumption":0,"error":""}`, nil
			},
		}
		res := p.AfterPrimaryExec(ctx, meta, 0)
		require.Empty(t, res.SkipReason)
		require.Equal(t, uint64(math.MaxUint64), res.ReadTS)
		require.False(t, res.Pinned)
		require.True(t, meta.ObservedMaxTS)
	})

	t.Run("non-KV start_ts=0 returns ZeroNonKv", func(t *testing.T) {
		meta := &StmtExecMeta{
			QueryLastQueryInfo: func(context.Context) (string, error) {
				return `{"txn_scope":"global","start_ts":0,"for_update_ts":0,"ru_consumption":0,"error":""}`, nil
			},
		}
		res := p.AfterPrimaryExec(ctx, meta, 0)
		require.Empty(t, res.SkipReason)
		require.Equal(t, uint64(0), res.ReadTS)
		require.True(t, res.Pinned)
	})

	t.Run("explicit RR caches and reuses txn start_ts", func(t *testing.T) {
		meta1 := &StmtExecMeta{
			InExplicitTxn: true,
			QueryLastQueryInfo: func(context.Context) (string, error) {
				return `{"txn_scope":"global","start_ts":450000000000000100,"for_update_ts":450000000000000100}`, nil
			},
		}
		res1 := p.AfterPrimaryExec(ctx, meta1, 0)
		require.Empty(t, res1.SkipReason)
		require.Equal(t, uint64(450000000000000100), res1.ReadTS)
		require.True(t, res1.Pinned)
		require.Equal(t, uint64(450000000000000100), meta1.ObservedPinnedTS)

		called := false
		meta2 := &StmtExecMeta{
			InExplicitTxn: true,
			CachedTxnTS:   meta1.ObservedPinnedTS,
			QueryLastQueryInfo: func(context.Context) (string, error) {
				called = true
				return "", nil
			},
		}
		res2 := p.AfterPrimaryExec(ctx, meta2, 0)
		require.False(t, called)
		require.Equal(t, uint64(450000000000000100), res2.ReadTS)
		require.True(t, res2.Pinned)
	})

	t.Run("explicit RC uses max(start_ts, for_update_ts) every statement", func(t *testing.T) {
		meta := &StmtExecMeta{
			InExplicitTxn:   true,
			IsReadCommitted: true,
			CachedTxnTS:     450000000000000100,
			QueryLastQueryInfo: func(context.Context) (string, error) {
				return `{"txn_scope":"global","start_ts":450000000000000100,"for_update_ts":450000000000000250}`, nil
			},
		}
		res := p.AfterPrimaryExec(ctx, meta, 0)
		require.Empty(t, res.SkipReason)
		require.Equal(t, uint64(450000000000000250), res.ReadTS)
		require.True(t, res.Pinned)
	})

	t.Run("unpinned_fresh provider returns MaxUint64 with 0 RTT", func(t *testing.T) {
		up := UnpinnedFreshTsProvider{}
		res := up.AfterPrimaryExec(ctx, &StmtExecMeta{WarningCount: 5}, 0)
		require.Empty(t, res.SkipReason)
		require.Equal(t, uint64(math.MaxUint64), res.ReadTS)
		require.False(t, res.Pinned)
		require.Equal(t, TsSourceUnpinnedFresh, res.TsSource)
	})

	t.Run("primary ERR skips @@tidb_last_query_info to preserve SHOW ERRORS", func(t *testing.T) {
		called := false
		meta := &StmtExecMeta{
			IsError: true,
			QueryLastQueryInfo: func(context.Context) (string, error) {
				called = true
				return `{"start_ts":450000000000000100,"for_update_ts":450000000000000100}`, nil
			},
		}
		res := p.AfterPrimaryExec(ctx, meta, 0)
		require.False(t, called)
		require.Empty(t, res.SkipReason)
		require.Equal(t, uint64(math.MaxUint64), res.ReadTS)
		require.False(t, res.Pinned)
		require.Equal(t, TsSourceLastQueryInfo, res.TsSource)
	})

	t.Run("EXPLAIN skips @@tidb_last_query_info and does not inherit stale start_ts", func(t *testing.T) {
		called := false
		meta := &StmtExecMeta{
			IsExplain: true,
			QueryLastQueryInfo: func(context.Context) (string, error) {
				called = true
				return `{"start_ts":450000000000000100,"for_update_ts":450000000000000100}`, nil
			},
		}
		res := p.AfterPrimaryExec(ctx, meta, 0)
		require.False(t, called)
		require.Empty(t, res.SkipReason)
		require.Equal(t, uint64(0), res.ReadTS)
		require.True(t, res.Pinned)
		require.Equal(t, TsSourceLastQueryInfo, res.TsSource)
	})

	t.Run("unknown isolation bypasses CachedTxnTS shortcut safely", func(t *testing.T) {
		called := false
		meta := &StmtExecMeta{
			InExplicitTxn:    true,
			IsolationUnknown: true,
			CachedTxnTS:      450000000000000100,
			QueryLastQueryInfo: func(context.Context) (string, error) {
				called = true
				return `{"start_ts":450000000000000100,"for_update_ts":450000000000000999}`, nil
			},
		}
		res := p.AfterPrimaryExec(ctx, meta, 0)
		require.True(t, called)
		require.Empty(t, res.SkipReason)
		require.Equal(t, uint64(450000000000000999), res.ReadTS)
		require.True(t, res.Pinned)
	})

	t.Run("stale read or tidb_snapshot bypasses CachedTxnTS and MaxTS shortcut", func(t *testing.T) {
		called := false
		meta := &StmtExecMeta{
			InExplicitTxn:          true,
			IsReadCommitted:        true,
			HasSnapshotOrStaleRead: true,
			CachedTxnTS:            450000000000000999,
			IsSingleTablePointEq:   true,
			KnownMaxTSTemplate:     true,
			QueryLastQueryInfo: func(context.Context) (string, error) {
				called = true
				return `{"start_ts":450000000000000111,"for_update_ts":450000000000000888}`, nil
			},
		}
		res := p.AfterPrimaryExec(ctx, meta, 0)
		require.True(t, called)
		require.Empty(t, res.SkipReason)
		require.Equal(t, uint64(450000000000000111), res.ReadTS)
		require.True(t, res.Pinned)
	})

	t.Run("zero TS on autocommit single-table point-equality maps to unpinned MaxTS (Go ExecStmt.PointGet short path)", func(t *testing.T) {
		meta := &StmtExecMeta{
			IsSingleTablePointEq: true,
			QueryLastQueryInfo: func(context.Context) (string, error) {
				return `{"txn_scope":"global","start_ts":0,"for_update_ts":0}`, nil
			},
		}
		res := p.AfterPrimaryExec(ctx, meta, 0)
		require.Empty(t, res.SkipReason)
		require.Equal(t, uint64(math.MaxUint64), res.ReadTS)
		require.False(t, res.Pinned)
		require.True(t, meta.ObservedMaxTS)
		require.Equal(t, TsSourceLastQueryInfo, res.TsSource)
	})

	t.Run("zero TS on non-KV query (SELECT 1) or explicit txn stays pinned at 0", func(t *testing.T) {
		nonKV := &StmtExecMeta{
			IsSingleTablePointEq: false,
			QueryLastQueryInfo: func(context.Context) (string, error) {
				return `{"txn_scope":"global","start_ts":0,"for_update_ts":0}`, nil
			},
		}
		res := p.AfterPrimaryExec(ctx, nonKV, 0)
		require.Empty(t, res.SkipReason)
		require.Equal(t, uint64(0), res.ReadTS)
		require.True(t, res.Pinned)
		require.False(t, nonKV.ObservedMaxTS)

		explicitTxn := &StmtExecMeta{
			InExplicitTxn:        true,
			IsSingleTablePointEq: true,
			QueryLastQueryInfo: func(context.Context) (string, error) {
				return `{"txn_scope":"global","start_ts":0,"for_update_ts":0}`, nil
			},
		}
		res2 := p.AfterPrimaryExec(ctx, explicitTxn, 0)
		require.Empty(t, res2.SkipReason)
		require.Equal(t, uint64(0), res2.ReadTS)
		require.True(t, res2.Pinned)
		require.False(t, explicitTxn.ObservedMaxTS)
	})
}
