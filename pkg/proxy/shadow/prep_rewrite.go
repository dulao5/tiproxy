// Copyright 2026 PingCAP, Inc.
// SPDX-License-Identifier: Apache-2.0

package shadow

import (
	"encoding/binary"
	"slices"
)

// ExtractParamTypes extracts the 2*numParams parameter-type bytes from a COM_STMT_EXECUTE
// packet when new_params_bound_flag == 1. Returns (nil, false) if numParams == 0,
// new_params_bound_flag == 0, or the packet is truncated.
func ExtractParamTypes(payload []byte, numParams int) ([]byte, bool) {
	if numParams <= 0 {
		return nil, false
	}
	nullBitmapLen := (numParams + 7) / 8
	flagOffset := 10 + nullBitmapLen
	if len(payload) <= flagOffset {
		return nil, false
	}
	if payload[flagOffset] != 1 {
		return nil, false
	}
	typesStart := flagOffset + 1
	typesEnd := typesStart + 2*numParams
	if len(payload) < typesEnd {
		return nil, false
	}
	return slices.Clone(payload[typesStart:typesEnd]), true
}

// RewriteStmtExecute rewrites a COM_STMT_EXECUTE packet for the shadow connection:
//  1. Replaces [1:5] with shadowStmtID.
//  2. When numParams > 0, guarantees new_params_bound_flag = 1 with explicit 2*numParams
//     type bytes (injecting cachedParamTypes if the client sent new_params_bound_flag = 0).
//
// This guarantees that dropping any prior new_params_bound_flag = 1 execute packet
// (due to queue_full, preserve_warnings, or sampling) can never cause parameter type
// desynchronization on the shadow backend.
func RewriteStmtExecute(origPayload []byte, shadowStmtID uint32, numParams int, cachedParamTypes []byte) ([]byte, bool) {
	if len(origPayload) < 10 {
		return nil, false
	}
	if numParams <= 0 {
		out := slices.Clone(origPayload)
		binary.LittleEndian.PutUint32(out[1:5], shadowStmtID)
		return out, true
	}

	nullBitmapLen := (numParams + 7) / 8
	flagOffset := 10 + nullBitmapLen
	if len(origPayload) <= flagOffset {
		return nil, false
	}

	if origPayload[flagOffset] == 1 {
		// Packet already carries new_params_bound_flag = 1 and explicit param types.
		if len(origPayload) < flagOffset+1+2*numParams {
			return nil, false
		}
		out := slices.Clone(origPayload)
		binary.LittleEndian.PutUint32(out[1:5], shadowStmtID)
		return out, true
	}

	// Client sent new_params_bound_flag = 0: splice in cachedParamTypes and flip flag to 1.
	if len(cachedParamTypes) != 2*numParams {
		return nil, false
	}
	values := origPayload[flagOffset+1:]
	out := make([]byte, 0, flagOffset+1+len(cachedParamTypes)+len(values))
	out = append(out, origPayload[:flagOffset]...)
	binary.LittleEndian.PutUint32(out[1:5], shadowStmtID)
	out = append(out, 1)
	out = append(out, cachedParamTypes...)
	out = append(out, values...)
	return out, true
}

// RewriteStmtIDOnly returns a copy of a prepared-statement command packet (such as
// COM_STMT_CLOSE or COM_STMT_RESET) with [1:5] replaced by shadowStmtID.
func RewriteStmtIDOnly(origPayload []byte, shadowStmtID uint32) ([]byte, bool) {
	if len(origPayload) < 5 {
		return nil, false
	}
	out := slices.Clone(origPayload)
	binary.LittleEndian.PutUint32(out[1:5], shadowStmtID)
	return out, true
}
