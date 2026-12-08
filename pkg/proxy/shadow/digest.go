// Copyright 2026 PingCAP, Inc.
// SPDX-License-Identifier: Apache-2.0

package shadow

import (
	"crypto/sha256"
	"encoding/binary"
	"hash"
	"math"

	pnet "github.com/pingcap/tiproxy/pkg/proxy/net"
)

// Wire protocol constants aligned 1:1 with tidb-rs crates/server/src/shadow.rs.
const (
	// ComShadowExec is the opt-in MySQL extension command byte for shadow execution.
	ComShadowExec byte = 0xf8

	// ShadowEnvelopeVersion is the binary header format version.
	ShadowEnvelopeVersion byte = 1

	// ShadowEnvelopeHeaderLen is the fixed byte length of the COM_SHADOW_EXEC header
	// following the outer 0xf8 command byte (including inner_cmd at offset 164).
	ShadowEnvelopeHeaderLen = 165

	// Envelope flag bits (byte offset 1 after 0xf8).
	FlagTsPinned              uint8 = 1 << 0
	FlagTsSourcePdInjected    uint8 = 1 << 1
	FlagInExplicitTxn         uint8 = 1 << 2
	FlagTsSourceUnpinnedFresh uint8 = 1 << 3

	// Protocol modes for WireDigest.
	ProtoModeText   uint8 = 0
	ProtoModeBinary uint8 = 1

	// Result kinds for WireDigest and COM_SHADOW_EXEC.
	ResultKindOK        uint8 = 1
	ResultKindResultSet uint8 = 2
	ResultKindERR       uint8 = 3
)

// WireDigest is the canonical bit-exact summary of a MySQL command response,
// aligned 1:1 with tidb-rs WireDigest.
type WireDigest struct {
	ProtoMode       uint8
	ResultKind      uint8
	ColDigest       [32]byte
	OrderedDigest   [32]byte
	UnorderedDigest [32]byte
	RowCount        uint64
	AffectedRows    uint64
	WarningCount    uint16
	ErrCode         uint16
	SQLState        [5]byte
	ErrMsgDigest    [32]byte
}

// MaxInnerRequestLen returns the maximum byte length of an inner request frame
// (inner_cmd || inner_payload) that can be wrapped in COM_SHADOW_EXEC without
// exceeding min(MaxPayloadLen, maxAllowedPacket).
func MaxInnerRequestLen(maxAllowedPacket uint64) int {
	limit := uint64(pnet.MaxPayloadLen)
	if maxAllowedPacket > 0 && maxAllowedPacket < limit {
		limit = maxAllowedPacket
	}
	// Outer command byte (1) + 164 bytes before inner_cmd = 165 overhead bytes
	// when innerFrame already includes inner_cmd at [0].
	if limit <= ShadowEnvelopeHeaderLen {
		return 0
	}
	return int(limit - ShadowEnvelopeHeaderLen)
}

// EncodeShadowExecPacket encodes a complete COM_SHADOW_EXEC command payload:
// 0xf8 || 165-byte fixed header (ending with inner_cmd at [164]) || innerPayload.
// Note that innerCmd is the first byte of the original client command (0x03 or 0x17)
// and innerPayload is the remaining bytes (originalRequest[1:]).
func EncodeShadowExecPacket(flags uint8, readTS uint64, digest WireDigest, innerCmd byte, innerPayload []byte) []byte {
	out := make([]byte, 1+ShadowEnvelopeHeaderLen+len(innerPayload))
	out[0] = ComShadowExec
	hdr := out[1 : 1+ShadowEnvelopeHeaderLen]

	hdr[0] = ShadowEnvelopeVersion
	hdr[1] = flags
	binary.LittleEndian.PutUint64(hdr[2:10], readTS)
	hdr[10] = digest.ResultKind
	copy(hdr[11:43], digest.ColDigest[:])
	copy(hdr[43:75], digest.OrderedDigest[:])
	copy(hdr[75:107], digest.UnorderedDigest[:])
	binary.LittleEndian.PutUint64(hdr[107:115], digest.RowCount)
	binary.LittleEndian.PutUint64(hdr[115:123], digest.AffectedRows)
	binary.LittleEndian.PutUint16(hdr[123:125], digest.WarningCount)
	binary.LittleEndian.PutUint16(hdr[125:127], digest.ErrCode)
	copy(hdr[127:132], digest.SQLState[:])
	copy(hdr[132:164], digest.ErrMsgDigest[:])
	hdr[164] = innerCmd

	copy(out[1+ShadowEnvelopeHeaderLen:], innerPayload)
	return out
}

type tapPhase uint8

const (
	tapPhaseInit tapPhase = iota
	tapPhaseColumns
	tapPhaseColEOF
	tapPhaseRows
	tapPhaseDone
)

// StreamDigestTap computes a WireDigest incrementally from logical MySQL response
// packets (without 4-byte physical headers, with >16 MiB packets already reassembled).
// It eliminates ClientDeprecateEOF framing differences and handles mid-stream ERR (0xff).
//
// Scope: single-result-set commands only (Complete becomes true after the first terminal
// OK/EOF/ERR packet and ignores SERVER_MORE_RESULTS_EXISTS, because multi-statement
// queries are excluded from shadow comparison by the classifier).
type StreamDigestTap struct {
	protoMode    uint8
	deprecateEOF bool
	phase        tapPhase

	expectedCols  uint32
	colsSeen      uint32
	colHasher     hash.Hash
	orderedHasher hash.Hash
	rowHasher     hash.Hash
	unorderedAcc  [4]uint64

	digest       WireDigest
	serverStatus uint16
	complete     bool
	malformed    bool
}

func NewStreamDigestTap(protoMode uint8, deprecateEOF bool) *StreamDigestTap {
	return &StreamDigestTap{
		protoMode:    protoMode,
		deprecateEOF: deprecateEOF,
		phase:        tapPhaseInit,
		rowHasher:    sha256.New(),
		digest: WireDigest{
			ProtoMode: protoMode,
		},
	}
}

// Complete reports whether a terminating OK, ERR, or ResultSet EOF/OK-EOF packet was observed.
func (t *StreamDigestTap) Complete() bool {
	return t.complete && !t.malformed
}

// Malformed reports whether the tap observed an unexpected or truncated packet.
func (t *StreamDigestTap) Malformed() bool {
	return t.malformed
}

// ServerStatus returns the MySQL server status flags extracted from the terminal OK/EOF packet.
func (t *StreamDigestTap) ServerStatus() uint16 {
	return t.serverStatus
}

// WarningCount returns the warning count extracted from the terminal OK/EOF packet.
func (t *StreamDigestTap) WarningCount() uint16 {
	return t.digest.WarningCount
}

// FeedLogicalPacket consumes one complete logical MySQL response packet payload
// (no 4-byte physical header).
func (t *StreamDigestTap) FeedLogicalPacket(payload []byte) {
	if t.phase == tapPhaseDone || t.malformed {
		return
	}
	if len(payload) == 0 {
		t.malformed = true
		return
	}
	defer func() {
		if r := recover(); r != nil {
			t.malformed = true
			t.complete = false
		}
	}()

	switch t.phase {
	case tapPhaseInit:
		t.feedInit(payload)
	case tapPhaseColumns:
		t.feedColumn(payload)
	case tapPhaseColEOF:
		t.feedColEOF(payload)
	case tapPhaseRows:
		t.feedRowOrEnd(payload)
	}
}

func (t *StreamDigestTap) feedInit(payload []byte) {
	switch payload[0] {
	case pnet.OKHeader.Byte():
		affected, status, warnings, ok := parseOKMetadata(payload)
		if !ok {
			t.malformed = true
			return
		}
		t.digest.ResultKind = ResultKindOK
		t.digest.AffectedRows = affected
		t.digest.WarningCount = warnings
		t.serverStatus = status
		t.phase = tapPhaseDone
		t.complete = true

	case pnet.ErrHeader.Byte():
		t.recordErrorPacket(payload)

	case pnet.LocalInFileHeader.Byte():
		t.malformed = true

	default:
		colCount, isNull, n, ok := parseLenEncIntSafe(payload)
		if !ok || isNull || n != len(payload) || colCount > math.MaxUint32 {
			t.malformed = true
			return
		}
		t.beginResultSet(uint32(colCount))
	}
}

func (t *StreamDigestTap) beginResultSet(colCount uint32) {
	t.digest.ResultKind = ResultKindResultSet
	t.expectedCols = colCount
	t.colsSeen = 0

	t.colHasher = sha256.New()
	var hdr [5]byte
	hdr[0] = t.protoMode
	binary.LittleEndian.PutUint32(hdr[1:5], colCount)
	_, _ = t.colHasher.Write(hdr[:])

	if colCount == 0 {
		t.finishColumns()
		if t.deprecateEOF {
			t.phase = tapPhaseRows
		} else {
			t.phase = tapPhaseColEOF
		}
	} else {
		t.phase = tapPhaseColumns
	}
}

func (t *StreamDigestTap) feedColumn(payload []byte) {
	if pnet.IsErrorPacket(payload[0]) {
		t.recordErrorPacket(payload)
		return
	}
	var lenBuf [4]byte
	binary.LittleEndian.PutUint32(lenBuf[:], uint32(len(payload)))
	_, _ = t.colHasher.Write(lenBuf[:])
	_, _ = t.colHasher.Write(payload)
	t.colsSeen++
	if t.colsSeen >= t.expectedCols {
		t.finishColumns()
		if t.deprecateEOF {
			t.phase = tapPhaseRows
		} else {
			t.phase = tapPhaseColEOF
		}
	}
}

func (t *StreamDigestTap) finishColumns() {
	if t.colHasher != nil {
		copy(t.digest.ColDigest[:], t.colHasher.Sum(nil))
		t.colHasher = nil
	}
	t.orderedHasher = sha256.New()
	_, _ = t.orderedHasher.Write([]byte{t.protoMode})
	_, _ = t.orderedHasher.Write(t.digest.ColDigest[:])
}

func (t *StreamDigestTap) feedColEOF(payload []byte) {
	if pnet.IsErrorPacket(payload[0]) {
		t.recordErrorPacket(payload)
		return
	}
	if !pnet.IsEOFPacket(payload[0], len(payload)) {
		t.malformed = true
		return
	}
	// If cursor exists, no rows follow in this command; mark malformed/incomplete
	// so cursor responses are never shadowed.
	if len(payload) >= 5 {
		status := binary.LittleEndian.Uint16(payload[3:5])
		t.serverStatus = status
		if status&pnet.ServerStatusCursorExists != 0 {
			t.malformed = true
			return
		}
	}
	t.phase = tapPhaseRows
}

func (t *StreamDigestTap) feedRowOrEnd(payload []byte) {
	if pnet.IsErrorPacket(payload[0]) {
		// Mid-stream ERR (0xff): discard partial ResultSet digest and transition to ERR.
		t.recordErrorPacket(payload)
		return
	}
	if !t.deprecateEOF {
		if pnet.IsEOFPacket(payload[0], len(payload)) {
			if len(payload) >= 5 {
				t.digest.WarningCount = binary.LittleEndian.Uint16(payload[1:3])
				t.serverStatus = binary.LittleEndian.Uint16(payload[3:5])
			}
			t.finalizeRows()
			return
		}
	} else {
		if pnet.IsResultSetOKPacket(payload[0], len(payload)) {
			_, status, warnings, ok := parseOKMetadata(payload)
			if !ok {
				t.malformed = true
				return
			}
			t.digest.WarningCount = warnings
			t.serverStatus = status
			t.finalizeRows()
			return
		}
	}

	// Regular logical row payload.
	var lenBuf [4]byte
	binary.LittleEndian.PutUint32(lenBuf[:], uint32(len(payload)))
	_, _ = t.orderedHasher.Write(lenBuf[:])
	_, _ = t.orderedHasher.Write(payload)

	t.rowHasher.Reset()
	_, _ = t.rowHasher.Write(lenBuf[:])
	_, _ = t.rowHasher.Write(payload)
	var rowSum [32]byte
	t.rowHasher.Sum(rowSum[:0])
	for k := range 4 {
		lane := binary.LittleEndian.Uint64(rowSum[k*8 : (k+1)*8])
		t.unorderedAcc[k] += lane
	}
	t.digest.RowCount++
}

func (t *StreamDigestTap) finalizeRows() {
	var cntBuf [8]byte
	binary.LittleEndian.PutUint64(cntBuf[:], t.digest.RowCount)
	_, _ = t.orderedHasher.Write(cntBuf[:])
	copy(t.digest.OrderedDigest[:], t.orderedHasher.Sum(nil))
	for k := range 4 {
		binary.LittleEndian.PutUint64(t.digest.UnorderedDigest[k*8:(k+1)*8], t.unorderedAcc[k])
	}
	t.phase = tapPhaseDone
	t.complete = true
}

func (t *StreamDigestTap) recordErrorPacket(payload []byte) {
	if len(payload) < 3 {
		t.malformed = true
		return
	}
	// Reset any partial ResultSet fields when transitioning mid-stream to ERR.
	t.digest = WireDigest{
		ProtoMode:  t.protoMode,
		ResultKind: ResultKindERR,
		ErrCode:    binary.LittleEndian.Uint16(payload[1:3]),
		SQLState:   [5]byte{'H', 'Y', '0', '0', '0'},
	}
	var errMsg []byte
	if len(payload) >= 9 && payload[3] == '#' {
		copy(t.digest.SQLState[:], payload[4:9])
		errMsg = payload[9:]
	} else if len(payload) > 3 {
		errMsg = payload[3:]
	}
	t.digest.ErrMsgDigest = sha256.Sum256(errMsg)
	t.colHasher = nil
	t.orderedHasher = nil
	t.unorderedAcc = [4]uint64{}
	t.phase = tapPhaseDone
	t.complete = true
}

// Digest returns the finalized WireDigest.
func (t *StreamDigestTap) Digest() WireDigest {
	return t.digest
}

// parseLenEncIntSafe decodes a MySQL length-encoded integer with strict bounds checking
// so truncated/malformed backend packets never panic on the forwarding hot path.
func parseLenEncIntSafe(b []byte) (num uint64, isNull bool, n int, ok bool) {
	if len(b) == 0 {
		return 0, false, 0, false
	}
	switch b[0] {
	case 0xfb:
		return 0, true, 1, true
	case 0xfc:
		if len(b) < 3 {
			return 0, false, 0, false
		}
		return uint64(binary.LittleEndian.Uint16(b[1:3])), false, 3, true
	case 0xfd:
		if len(b) < 4 {
			return 0, false, 0, false
		}
		return uint64(b[1]) | uint64(b[2])<<8 | uint64(b[3])<<16, false, 4, true
	case 0xfe:
		if len(b) < 9 {
			return 0, false, 0, false
		}
		return binary.LittleEndian.Uint64(b[1:9]), false, 9, true
	case 0xff:
		return 0, false, 0, false
	default:
		return uint64(b[0]), false, 1, true
	}
}

// parseOKMetadata parses affected_rows, status_flags, and warning_count from a MySQL OK (0x00)
// or DeprecateEOF OK-EOF (0xfe) packet.
func parseOKMetadata(pkt []byte) (affectedRows uint64, status uint16, warnings uint16, ok bool) {
	if len(pkt) < 7 {
		return 0, 0, 0, false
	}
	pos := 1
	affected, isNull, n, valid := parseLenEncIntSafe(pkt[pos:])
	if !valid || isNull {
		return 0, 0, 0, false
	}
	pos += n
	if pos >= len(pkt) {
		return 0, 0, 0, false
	}
	_, isNull, n, valid = parseLenEncIntSafe(pkt[pos:])
	if !valid || isNull {
		return 0, 0, 0, false
	}
	pos += n
	if pos+4 > len(pkt) {
		return 0, 0, 0, false
	}
	status = binary.LittleEndian.Uint16(pkt[pos : pos+2])
	warnings = binary.LittleEndian.Uint16(pkt[pos+2 : pos+4])
	return affected, status, warnings, true
}

// PhysicalFrameTap implements a streaming physical MySQL packet parser (4-byte header
// stripping + MaxPayloadLen multi-packet reassembly) feeding a StreamDigestTap.
// It can be attached directly to PacketIO.ForwardUntil's wire stream so large ResultSets
// are digested in O(single logical packet) memory without materializing rows.
type PhysicalFrameTap struct {
	tap *StreamDigestTap

	hdrBuf     [4]byte
	hdrFilled  int
	pktRemain  int
	pktFullLen int
	inPayload  bool

	// Multi-packet reassembly buffer (only grows if a single logical packet >= MaxPayloadLen,
	// or holds the current single logical packet payload).
	logicalBuf []byte
	assembling bool
}

func NewPhysicalFrameTap(tap *StreamDigestTap) *PhysicalFrameTap {
	return &PhysicalFrameTap{
		tap: tap,
	}
}

// Tap returns the underlying StreamDigestTap.
func (f *PhysicalFrameTap) Tap() *StreamDigestTap {
	return f.tap
}

// FeedLogical implements pnet.ForwardTap for complete logical packets returned by ReadPacket.
func (f *PhysicalFrameTap) FeedLogical(payload []byte) {
	f.tap.FeedLogicalPacket(payload)
}

// Write consumes raw wire bytes (including 4-byte MySQL physical headers) copied by ForwardUntil.
// It always returns len(p), nil so it can never fail or interrupt the primary client stream.
func (f *PhysicalFrameTap) Write(p []byte) (int, error) {
	total := len(p)
	if f.tap == nil || f.tap.Malformed() || f.tap.Complete() {
		return total, nil
	}
	defer func() {
		if r := recover(); r != nil {
			f.tap.malformed = true
			f.tap.complete = false
		}
	}()
	for len(p) > 0 {
		if !f.inPayload {
			need := 4 - f.hdrFilled
			take := min(need, len(p))
			copy(f.hdrBuf[f.hdrFilled:], p[:take])
			f.hdrFilled += take
			p = p[take:]
			if f.hdrFilled < 4 {
				break
			}
			f.pktFullLen = int(uint32(f.hdrBuf[0]) | uint32(f.hdrBuf[1])<<8 | uint32(f.hdrBuf[2])<<16)
			f.pktRemain = f.pktFullLen
			f.hdrFilled = 0
			f.inPayload = true
			if !f.assembling {
				f.logicalBuf = f.logicalBuf[:0]
			}
			if f.pktRemain == 0 {
				// Zero-length terminal fragment of a multi-packet payload (exact multiple of MaxPayloadLen)
				// or an empty logical packet.
				f.inPayload = false
				f.assembling = false
				f.tap.FeedLogicalPacket(f.logicalBuf)
				f.logicalBuf = f.logicalBuf[:0]
			}
			continue
		}

		take := min(f.pktRemain, len(p))
		f.logicalBuf = append(f.logicalBuf, p[:take]...)
		f.pktRemain -= take
		p = p[take:]

		if f.pktRemain == 0 {
			f.inPayload = false
			if f.pktFullLen == pnet.MaxPayloadLen {
				// Logical packet continues in the next physical frame.
				f.assembling = true
			} else {
				f.assembling = false
				f.tap.FeedLogicalPacket(f.logicalBuf)
				// Release oversized single-row buffers promptly so RSS stays bounded.
				if cap(f.logicalBuf) > 64*1024 {
					f.logicalBuf = nil
				} else {
					f.logicalBuf = f.logicalBuf[:0]
				}
			}
		}
	}
	return total, nil
}
