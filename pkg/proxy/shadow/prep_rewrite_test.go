// Copyright 2026 PingCAP, Inc.
// SPDX-License-Identifier: Apache-2.0

package shadow

import (
	"encoding/binary"
	"testing"

	pnet "github.com/pingcap/tiproxy/pkg/proxy/net"
	"github.com/stretchr/testify/require"
)

func buildStmtExecutePacket(stmtID uint32, flags byte, nullBitmap []byte, newParamsFlag byte, paramTypes []byte, values []byte) []byte {
	out := make([]byte, 10)
	out[0] = pnet.ComStmtExecute.Byte()
	binary.LittleEndian.PutUint32(out[1:5], stmtID)
	out[5] = flags
	binary.LittleEndian.PutUint32(out[6:10], 1)
	if len(nullBitmap) > 0 {
		out = append(out, nullBitmap...)
		out = append(out, newParamsFlag)
		if newParamsFlag == 1 {
			out = append(out, paramTypes...)
		}
		out = append(out, values...)
	}
	return out
}

func TestPrepRewriteAndParamTypesInjection(t *testing.T) {
	// 2 parameters: 1-byte null bitmap, 4 bytes paramTypes (MYSQL_TYPE_LONG x2), 8 bytes values.
	paramTypes := []byte{0x03, 0x00, 0x03, 0x00}
	values := []byte{1, 0, 0, 0, 2, 0, 0, 0}

	// First execute carries new_params_bound_flag = 1.
	firstExec := buildStmtExecutePacket(10, 0, []byte{0x00}, 1, paramTypes, values)
	extracted, ok := ExtractParamTypes(firstExec, 2)
	require.True(t, ok)
	require.Equal(t, paramTypes, extracted)

	// Rewriting first execute maps stmtID 10 -> 42 and keeps flag = 1.
	rewritten1, ok := RewriteStmtExecute(firstExec, 42, 2, extracted)
	require.True(t, ok)
	require.Equal(t, uint32(42), binary.LittleEndian.Uint32(rewritten1[1:5]))
	require.Equal(t, byte(1), rewritten1[11])
	require.Equal(t, paramTypes, rewritten1[12:16])
	require.Equal(t, values, rewritten1[16:])

	// Second execute carries new_params_bound_flag = 0 (no paramTypes on wire),
	// simulating first execute having been dropped by queue_full.
	secondExec := buildStmtExecutePacket(10, 0, []byte{0x00}, 0, nil, values)
	_, ok = ExtractParamTypes(secondExec, 2)
	require.False(t, ok)

	// RewriteStmtExecute injects cached paramTypes and sets new_params_bound_flag = 1!
	rewritten2, ok := RewriteStmtExecute(secondExec, 42, 2, extracted)
	require.True(t, ok)
	require.Equal(t, rewritten1, rewritten2)

	// Missing cached paramTypes for flag=0 fails cleanly (no malformed packet sent).
	_, ok = RewriteStmtExecute(secondExec, 42, 2, nil)
	require.False(t, ok)

	// Zero-parameter execute only rewrites stmtID.
	zeroParam := buildStmtExecutePacket(10, 0, nil, 0, nil, nil)
	rewritten0, ok := RewriteStmtExecute(zeroParam, 99, 0, nil)
	require.True(t, ok)
	require.Equal(t, uint32(99), binary.LittleEndian.Uint32(rewritten0[1:5]))
	require.Equal(t, len(zeroParam), len(rewritten0))

	// RewriteStmtIDOnly for COM_STMT_CLOSE.
	closePkt := []byte{pnet.ComStmtClose.Byte(), 10, 0, 0, 0}
	rewrittenClose, ok := RewriteStmtIDOnly(closePkt, 42)
	require.True(t, ok)
	require.Equal(t, uint32(42), binary.LittleEndian.Uint32(rewrittenClose[1:5]))
}
