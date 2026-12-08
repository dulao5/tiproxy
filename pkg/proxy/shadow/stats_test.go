// Copyright 2026 PingCAP, Inc.
// SPDX-License-Identifier: Apache-2.0

package shadow

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestStatsSnapshotCategories(t *testing.T) {
	s := NewStats()
	s.RecordRequest("query", ActionShadowed)
	s.RecordRequest("query", ActionShadowed)
	s.RecordRequest("set", ActionStateSynced)
	s.RecordRequest("query", ActionPinned)
	s.RecordSkip("query", SkipReasonWrite)
	s.RecordSkip("query", SkipReasonExplicitTxn)
	s.RecordSkip("query", SkipReasonDirtyTxn)
	s.RecordSkip("query", SkipReasonSideEffectFunc)
	s.RecordSkip("query", SkipReasonSystemTable)
	s.RecordSkip("query", SkipReasonPreserveWarnings)
	s.RecordSkip("query", SkipReasonStreamingLarge)
	s.RecordDrop(DropReasonQueueFull)
	s.RecordDrop(DropReasonGlobalLimit)
	s.RecordDrop(DropReasonNoBackend)
	s.RecordResync(ResyncResultOK)
	s.RecordResync(ResyncResultSkipped8146)
	s.RecordResync(ResyncResultSkippedBindings)
	s.RecordResync(ResyncResultFailed)
	s.ObserveTsFetch(250 * time.Microsecond)

	snap := s.Snapshot()
	require.Equal(t, uint64(2), snap.Shadowed)
	require.Equal(t, uint64(1), snap.StateSynced)
	require.Equal(t, uint64(1), snap.Pinned)
	require.Equal(t, uint64(1), snap.SkippedWrite)
	require.Equal(t, uint64(1), snap.SkippedExplicitTxn)
	require.Equal(t, uint64(1), snap.SkippedDirtyTxn)
	require.Equal(t, uint64(1), snap.SkippedSideEffectFunc)
	require.Equal(t, uint64(1), snap.SkippedSystemTable)
	require.Equal(t, uint64(1), snap.SkippedPreserveWarning)
	require.Equal(t, uint64(1), snap.SkippedOther)
	require.Equal(t, uint64(2), snap.DroppedBackpressure)
	require.Equal(t, uint64(1), snap.DroppedNoBackend)
	require.Equal(t, uint64(1), snap.ResyncOK)
	require.Equal(t, uint64(2), snap.ResyncSkipped)
	require.Equal(t, uint64(1), snap.ResyncFailed)
	require.Equal(t, uint64(1), snap.SkippedByReason[SkipReasonStreamingLarge])
	require.Equal(t, uint64(1), snap.DroppedByReason[DropReasonQueueFull])
}
