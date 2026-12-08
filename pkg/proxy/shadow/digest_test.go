// Copyright 2026 PingCAP, Inc.
// SPDX-License-Identifier: Apache-2.0

package shadow

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"math/rand/v2"
	"testing"

	pnet "github.com/pingcap/tiproxy/pkg/proxy/net"
	"github.com/stretchr/testify/require"
)

func makePhysicalPacket(seq byte, payload []byte) []byte {
	var out []byte
	for {
		chunkLen := min(len(payload), pnet.MaxPayloadLen)
		var hdr [4]byte
		hdr[0] = byte(chunkLen)
		hdr[1] = byte(chunkLen >> 8)
		hdr[2] = byte(chunkLen >> 16)
		hdr[3] = seq
		seq++
		out = append(out, hdr[:]...)
		out = append(out, payload[:chunkLen]...)
		payload = payload[chunkLen:]
		if chunkLen < pnet.MaxPayloadLen {
			break
		}
	}
	return out
}

func makeOKPacket(header byte, affected, lastInsertID uint64, status, warnings uint16) []byte {
	var b []byte
	b = append(b, header)
	b = pnet.DumpLengthEncodedInt(b, affected)
	b = pnet.DumpLengthEncodedInt(b, lastInsertID)
	var tail [4]byte
	binary.LittleEndian.PutUint16(tail[0:2], status)
	binary.LittleEndian.PutUint16(tail[2:4], warnings)
	b = append(b, tail[:]...)
	return b
}

func makeEOFPacket(warnings, status uint16) []byte {
	var b [5]byte
	b[0] = pnet.EOFHeader.Byte()
	binary.LittleEndian.PutUint16(b[1:3], warnings)
	binary.LittleEndian.PutUint16(b[3:5], status)
	return b[:]
}

func makeErrPacket(code uint16, sqlState string, msg string) []byte {
	var b []byte
	b = append(b, pnet.ErrHeader.Byte())
	var c [2]byte
	binary.LittleEndian.PutUint16(c[:], code)
	b = append(b, c[:]...)
	b = append(b, '#')
	b = append(b, []byte(sqlState)...)
	b = append(b, []byte(msg)...)
	return b
}

func TestStreamDigestDeprecateEOFParityAndMultiset(t *testing.T) {
	col1 := []byte("col-def-1")
	col2 := []byte("col-def-2")
	rowA := []byte{0x01, 'a', 0x01, '1'}
	rowB := []byte{0x01, 'b', 0x01, '2'}

	// Stream with ClientDeprecateEOF = false (includes column-end EOF packet).
	tapLegacy := NewStreamDigestTap(ProtoModeText, false)
	frameLegacy := NewPhysicalFrameTap(tapLegacy)
	var wireLegacy []byte
	wireLegacy = append(wireLegacy, makePhysicalPacket(1, []byte{2})...)
	wireLegacy = append(wireLegacy, makePhysicalPacket(2, col1)...)
	wireLegacy = append(wireLegacy, makePhysicalPacket(3, col2)...)
	wireLegacy = append(wireLegacy, makePhysicalPacket(4, makeEOFPacket(0, 0x0002))...) // col-end EOF skipped
	wireLegacy = append(wireLegacy, makePhysicalPacket(5, rowA)...)
	wireLegacy = append(wireLegacy, makePhysicalPacket(6, rowB)...)
	wireLegacy = append(wireLegacy, makePhysicalPacket(7, rowA)...) // duplicate rowA tests non-canceling multiset
	wireLegacy = append(wireLegacy, makePhysicalPacket(8, makeEOFPacket(3, 0x0002))...)

	// Feed in awkward chunk sizes (7 bytes at a time) to stress header/payload splitting.
	for i := 0; i < len(wireLegacy); i += 7 {
		end := min(i+7, len(wireLegacy))
		n, err := frameLegacy.Write(wireLegacy[i:end])
		require.NoError(t, err)
		require.Equal(t, end-i, n)
	}
	require.True(t, tapLegacy.Complete())

	// Stream with ClientDeprecateEOF = true (no col-end EOF, ends with OK-EOF).
	tapDeprecate := NewStreamDigestTap(ProtoModeText, true)
	frameDeprecate := NewPhysicalFrameTap(tapDeprecate)
	var wireDep []byte
	wireDep = append(wireDep, makePhysicalPacket(1, []byte{2})...)
	wireDep = append(wireDep, makePhysicalPacket(2, col1)...)
	wireDep = append(wireDep, makePhysicalPacket(3, col2)...)
	wireDep = append(wireDep, makePhysicalPacket(4, rowA)...)
	wireDep = append(wireDep, makePhysicalPacket(5, rowB)...)
	wireDep = append(wireDep, makePhysicalPacket(6, rowA)...)
	wireDep = append(wireDep, makePhysicalPacket(7, makeOKPacket(pnet.EOFHeader.Byte(), 0, 0, 0x0002, 3))...)
	_, err := frameDeprecate.Write(wireDep)
	require.NoError(t, err)
	require.True(t, tapDeprecate.Complete())

	// Legacy EOF and DeprecateEOF must produce bit-identical WireDigests!
	require.Equal(t, tapLegacy.Digest(), tapDeprecate.Digest())
	require.Equal(t, uint64(3), tapLegacy.Digest().RowCount)
	require.Equal(t, uint16(3), tapLegacy.Digest().WarningCount)

	// Reordered rows (rowB, rowA, rowA): same ColDigest & UnorderedDigest, different OrderedDigest.
	tapReordered := NewStreamDigestTap(ProtoModeText, true)
	tapReordered.FeedLogicalPacket([]byte{2})
	tapReordered.FeedLogicalPacket(col1)
	tapReordered.FeedLogicalPacket(col2)
	tapReordered.FeedLogicalPacket(rowB)
	tapReordered.FeedLogicalPacket(rowA)
	tapReordered.FeedLogicalPacket(rowA)
	tapReordered.FeedLogicalPacket(makeOKPacket(pnet.EOFHeader.Byte(), 0, 0, 0x0002, 3))
	require.True(t, tapReordered.Complete())
	require.Equal(t, tapLegacy.Digest().ColDigest, tapReordered.Digest().ColDigest)
	require.Equal(t, tapLegacy.Digest().UnorderedDigest, tapReordered.Digest().UnorderedDigest)
	require.NotEqual(t, tapLegacy.Digest().OrderedDigest, tapReordered.Digest().OrderedDigest)

	// Duplicate rows do NOT cancel out (unlike XOR): [rowA, rowA] != [].
	tapTwoA := NewStreamDigestTap(ProtoModeText, true)
	tapTwoA.FeedLogicalPacket([]byte{1})
	tapTwoA.FeedLogicalPacket(col1)
	tapTwoA.FeedLogicalPacket(rowA)
	tapTwoA.FeedLogicalPacket(rowA)
	tapTwoA.FeedLogicalPacket(makeOKPacket(pnet.EOFHeader.Byte(), 0, 0, 0x0002, 0))
	require.NotEqual(t, [32]byte{}, tapTwoA.Digest().UnorderedDigest)
}

func TestStreamDigestMidStreamErrorAndOK(t *testing.T) {
	// Standalone OK packet.
	tapOK := NewStreamDigestTap(ProtoModeText, true)
	tapOK.FeedLogicalPacket(makeOKPacket(pnet.OKHeader.Byte(), 5, 99, 0x0002, 2))
	require.True(t, tapOK.Complete())
	require.Equal(t, ResultKindOK, tapOK.Digest().ResultKind)
	require.Equal(t, uint64(5), tapOK.Digest().AffectedRows)
	require.Equal(t, uint16(2), tapOK.Digest().WarningCount)

	// Mid-stream ERR (0xff) after columns + 1 row discards partial ResultSet and transitions to ERR.
	tapErr := NewStreamDigestTap(ProtoModeBinary, true)
	tapErr.FeedLogicalPacket([]byte{1})
	tapErr.FeedLogicalPacket([]byte("col1"))
	tapErr.FeedLogicalPacket([]byte{0x00, 0x00, 1, 2, 3})
	tapErr.FeedLogicalPacket(makeErrPacket(1146, "42S02", "Table 'test.missing' doesn't exist"))
	require.True(t, tapErr.Complete())
	d := tapErr.Digest()
	require.Equal(t, ResultKindERR, d.ResultKind)
	require.Equal(t, uint16(1146), d.ErrCode)
	require.Equal(t, [5]byte{'4', '2', 'S', '0', '2'}, d.SQLState)
	require.Equal(t, sha256.Sum256([]byte("Table 'test.missing' doesn't exist")), d.ErrMsgDigest)
	require.Equal(t, uint64(0), d.RowCount)
	require.Equal(t, [32]byte{}, d.ColDigest)
}

func TestPhysicalFrameTapMultiPacketReassembly(t *testing.T) {
	// Construct a >16 MiB single row split across two MySQL physical packets.
	bigRow := bytes.Repeat([]byte{'x'}, pnet.MaxPayloadLen+123)
	col := []byte("bigcol")

	tapPhysical := NewStreamDigestTap(ProtoModeText, true)
	ft := NewPhysicalFrameTap(tapPhysical)
	_, err := ft.Write(makePhysicalPacket(1, []byte{1}))
	require.NoError(t, err)
	_, err = ft.Write(makePhysicalPacket(2, col))
	require.NoError(t, err)
	_, err = ft.Write(makePhysicalPacket(3, bigRow))
	require.NoError(t, err)
	_, err = ft.Write(makePhysicalPacket(5, makeOKPacket(pnet.EOFHeader.Byte(), 0, 0, 0x0002, 0)))
	require.NoError(t, err)
	require.True(t, tapPhysical.Complete())

	// Compare with direct logical feed.
	tapLogical := NewStreamDigestTap(ProtoModeText, true)
	tapLogical.FeedLogicalPacket([]byte{1})
	tapLogical.FeedLogicalPacket(col)
	tapLogical.FeedLogicalPacket(bigRow)
	tapLogical.FeedLogicalPacket(makeOKPacket(pnet.EOFHeader.Byte(), 0, 0, 0x0002, 0))
	require.True(t, tapLogical.Complete())
	require.Equal(t, tapLogical.Digest(), tapPhysical.Digest())
}

func TestEncodeShadowExecPacketLayout(t *testing.T) {
	d := WireDigest{
		ProtoMode:    ProtoModeText,
		ResultKind:   ResultKindResultSet,
		RowCount:     42,
		AffectedRows: 0,
		WarningCount: 1,
		ErrCode:      0,
		SQLState:     [5]byte{'0', '0', '0', '0', '0'},
	}
	for i := range 32 {
		d.ColDigest[i] = byte(i + 1)
		d.OrderedDigest[i] = byte(i + 33)
		d.UnorderedDigest[i] = byte(i + 65)
		d.ErrMsgDigest[i] = byte(i + 97)
	}

	flags := FlagTsPinned | FlagInExplicitTxn
	readTS := uint64(450000000000000123)
	innerSQL := []byte("SELECT 1")
	pkt := EncodeShadowExecPacket(flags, readTS, d, pnet.ComQuery.Byte(), innerSQL)

	require.Equal(t, 1+ShadowEnvelopeHeaderLen+len(innerSQL), len(pkt))
	require.Equal(t, ComShadowExec, pkt[0])
	hdr := pkt[1 : 1+ShadowEnvelopeHeaderLen]
	require.Equal(t, ShadowEnvelopeVersion, hdr[0])
	require.Equal(t, flags, hdr[1])
	require.Equal(t, readTS, binary.LittleEndian.Uint64(hdr[2:10]))
	require.Equal(t, ResultKindResultSet, hdr[10])
	require.Equal(t, d.ColDigest[:], hdr[11:43])
	require.Equal(t, d.OrderedDigest[:], hdr[43:75])
	require.Equal(t, d.UnorderedDigest[:], hdr[75:107])
	require.Equal(t, uint64(42), binary.LittleEndian.Uint64(hdr[107:115]))
	require.Equal(t, uint64(0), binary.LittleEndian.Uint64(hdr[115:123]))
	require.Equal(t, uint16(1), binary.LittleEndian.Uint16(hdr[123:125]))
	require.Equal(t, uint16(0), binary.LittleEndian.Uint16(hdr[125:127]))
	require.Equal(t, d.SQLState[:], hdr[127:132])
	require.Equal(t, d.ErrMsgDigest[:], hdr[132:164])
	require.Equal(t, pnet.ComQuery.Byte(), hdr[164])
	require.Equal(t, innerSQL, pkt[1+ShadowEnvelopeHeaderLen:])

	require.Equal(t, pnet.MaxPayloadLen-ShadowEnvelopeHeaderLen, MaxInnerRequestLen(0))
	require.Equal(t, 4096-ShadowEnvelopeHeaderLen, MaxInnerRequestLen(4096))
}

// TestDigestGoldenVectors pins fixed SHA-256 hex vectors matching tidb-rs DigestPacketSink
// so any accidental wire-digest drift on the Go side fails immediately.
func TestDigestGoldenVectors(t *testing.T) {
	col1 := []byte("col-def-1")
	col2 := []byte("col-def-2")
	row1 := []byte("\x011\x05alpha")
	row2 := []byte("\x012\x04beta")

	tap := NewStreamDigestTap(ProtoModeText, true)
	tap.FeedLogicalPacket([]byte{2})
	tap.FeedLogicalPacket(col1)
	tap.FeedLogicalPacket(col2)
	tap.FeedLogicalPacket(row1)
	tap.FeedLogicalPacket(row2)
	tap.FeedLogicalPacket(row1) // duplicate row exercises multiset addition
	tap.FeedLogicalPacket(makeOKPacket(pnet.EOFHeader.Byte(), 0, 0, 0x0002, 0))
	require.True(t, tap.Complete())

	d := tap.Digest()
	require.Equal(t, ResultKindResultSet, d.ResultKind)
	require.Equal(t, uint64(3), d.RowCount)
	require.Equal(t, "b5bb4414f8adcb6119823d6e6484ca59b5ed6533ed94695c24864464e49a2da8", hex.EncodeToString(d.ColDigest[:]))
	require.Equal(t, "1d2d87d3e3dc11b4cbfbf74b1e3df6ad5f9b510dc8aa1aa10bc2889c28745b5c", hex.EncodeToString(d.OrderedDigest[:]))
	require.Equal(t, "c408e340eb408d7301f6e493c0fcecc8aa11fcd6fa54505fc9f6d7457bdcdd0b", hex.EncodeToString(d.UnorderedDigest[:]))

	errTap := NewStreamDigestTap(ProtoModeText, true)
	errTap.FeedLogicalPacket(makeErrPacket(1146, "42S02", "Table 'test.missing' doesn't exist"))
	require.True(t, errTap.Complete())
	ed := errTap.Digest()
	require.Equal(t, ResultKindERR, ed.ResultKind)
	require.Equal(t, uint16(1146), ed.ErrCode)
	require.Equal(t, [5]byte{'4', '2', 'S', '0', '2'}, ed.SQLState)
	require.Equal(t, "21f60b6a07f8c95d30bf7df6b56dc5814c40a8c906c9a8776103d54fb52fb123", hex.EncodeToString(ed.ErrMsgDigest[:]))
}

func TestStreamDigestTapMalformedNoPanic(t *testing.T) {
	// Explicit truncated length-encoded integer cases that would previously panic on slice bounds.
	malformedPayloads := [][]byte{
		{},
		{0xfc},
		{0xfc, 0x01},
		{0xfd, 0x01, 0x02},
		{0xfe, 0x01, 0x02, 0x03},
		{0x00, 0xfc, 0x01, 0x00, 0x00, 0x00, 0x00},
		{0x00, 0xfe, 0x01, 0x02, 0x03, 0x04, 0x05},
		{0x00, 0x00, 0xfe, 0x01, 0x02, 0x03, 0x04},
		{0xfe, 0xfe, 0x01, 0x02, 0x03, 0x04, 0x05},
		{0xff},
		{0xff, 0x01},
	}
	for _, p := range malformedPayloads {
		for _, depEOF := range []bool{false, true} {
			require.NotPanics(t, func() {
				tap := NewStreamDigestTap(ProtoModeText, depEOF)
				tap.FeedLogicalPacket(p)
				require.False(t, tap.Complete())
			})
		}
	}

	// Randomized malformed logical and physical streams must never panic.
	rng := rand.New(rand.NewPCG(42, 99))
	for range 5000 {
		depEOF := rng.IntN(2) == 1
		tap := NewStreamDigestTap(ProtoModeText, depEOF)
		phys := NewPhysicalFrameTap(NewStreamDigestTap(ProtoModeText, depEOF))
		nPkts := 1 + rng.IntN(6)
		require.NotPanics(t, func() {
			for range nPkts {
				n := rng.IntN(32)
				buf := make([]byte, n)
				for i := range buf {
					buf[i] = byte(rng.Uint32())
				}
				tap.FeedLogicalPacket(buf)
				_, _ = phys.Write(buf)
			}
		})
	}
}
