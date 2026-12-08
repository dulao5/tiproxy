// Copyright 2026 PingCAP, Inc.
// SPDX-License-Identifier: Apache-2.0

package backend

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"maps"
	"math/rand/v2"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-mysql-org/go-mysql/mysql"
	"github.com/pingcap/tidb/pkg/parser"
	"github.com/pingcap/tidb/pkg/parser/ast"
	pmysql "github.com/pingcap/tidb/pkg/parser/mysql"
	"github.com/pingcap/tidb/pkg/parser/opcode"
	"github.com/pingcap/tiproxy/lib/config"
	"github.com/pingcap/tiproxy/lib/util/errors"
	"github.com/pingcap/tiproxy/pkg/balance/observer"
	pnet "github.com/pingcap/tiproxy/pkg/proxy/net"
	"github.com/pingcap/tiproxy/pkg/proxy/proxyprotocol"
	"github.com/pingcap/tiproxy/pkg/proxy/shadow"
	"github.com/pingcap/tiproxy/pkg/sqlreplay/sessionstates"
	"github.com/pingcap/tiproxy/pkg/util/waitgroup"
	"github.com/siddontang/go/hack"
	"go.uber.org/zap"
)

const (
	maxKnownMaxTSTemplates        = 256
	maxTSTemplateReverifyInterval = 1024
	resyncBackoffInitial          = time.Second
	resyncBackoffMax              = time.Minute
	errCodeSessionStateFail       = 8146
	errCodeNotSupportedYet        = 1235
)

type primaryPrepStmt struct {
	sql                 string
	numParams           int
	lastBoundParamTypes []byte
	disabled            bool
}

type shadowAuthSnapshot struct {
	user              string
	dbname            string
	attrs             map[string]string
	collation         uint8
	capability        pnet.Capability
	zstdLevel         int
	requireBackendTLS bool
	proxyProtocol     bool
	proxyHeader       *proxyprotocol.Proxy
	connBufferSize    int
	dialTimeout       time.Duration
}

type shadowTaskKind uint8

const (
	taskAttachOrResync shadowTaskKind = iota
	taskStateSync
	taskCompare
)

type shadowTask struct {
	kind       shadowTaskKind
	enqueuedAt time.Time
	byteSize   int64

	// For taskAttachOrResync:
	resyncGen     uint64
	sessionStates string
	sessionToken  string
	authSnap      shadowAuthSnapshot

	// For taskStateSync / taskCompare:
	cmd               pnet.Command
	request           []byte
	primaryStmtID     uint32
	numParams         int
	cachedParamTypes  []byte
	maxAllowedPacket  uint64
	forceAutocommitOn bool

	// For taskCompare:
	flags  uint8
	readTS uint64
	digest shadow.WireDigest
}

type shadowExecContext struct {
	enabled          bool
	cmd              pnet.Command
	cmdLabel         string
	request          []byte
	streamingForward bool
	classify         shadow.ClassifyResult
	tap              *shadow.PhysicalFrameTap
	primaryStmtID    uint32
	templateKey      string
	skippedForResync bool
}

// shadowSession manages per-connection shadow-read state, non-blocking FIFO queueing,
// lazy shadow connection lifecycle, psIDMapping, and in-place session resynchronization.
// Primary-side methods (prepareCommand / finishCommand) run exclusively under
// BackendConnManager.processLock and never wait on shadow network I/O.
type shadowSession struct {
	mgr    *ShadowManager
	logger *zap.Logger

	// Primary-side state (guarded by BackendConnManager.processLock):
	attached                bool
	seenDisabled            bool
	inExplicitTxn           bool
	txnDirty                bool
	isReadCommitted         bool
	oneShotReadCommitted    bool
	txReadTSActive          bool
	isolationUnknown        bool
	snapshotUnknown         bool
	stalenessUnknown        bool
	cachedTxnTS             uint64
	currentDB               string
	sqlMode                 pmysql.SQLMode
	tidbSnapshot            string
	tidbReadStaleness       string
	maxAllowedPacket        uint64
	sessionPinned           bool
	pinRecoverableAtTxn     bool
	tryUnpinAtTxn           bool
	sessionDirtyNeedsResync bool
	resyncGen               uint64
	resyncBackoff           time.Duration
	nextResyncAt            time.Time
	syncFailStreak          int
	lastSyncFailAt          time.Time
	resyncPausedBy8146      bool
	resyncPausedByBindings  bool
	primaryPrepStmts        map[uint32]*primaryPrepStmt
	knownMaxTSTemplates     map[string]uint32
	rng                     *rand.Rand
	nowFunc                 func() time.Time

	// Cross-goroutine coordination (lock-free / connMu):
	workerNeedsResync        atomic.Bool
	workerResyncFailed       atomic.Bool
	workerResyncSucceededGen atomic.Uint64
	workerBlockedBindings    atomic.Bool
	connQueueBytes           atomic.Int64
	taskCh                   chan shadowTask
	cancelFunc               context.CancelFunc
	wg                       waitgroup.WaitGroup
	closed                   atomic.Bool
	connMu                   sync.Mutex
	shadowConn               net.Conn

	// Worker-side state (accessed exclusively by workerLoop):
	shadowIO        pnet.PacketIO
	shadowBackend   observer.ShadowBackend
	hasShadowBE     bool
	shadowCap       pnet.Capability
	psIDMapping     map[uint32]uint32
	psBlocked       map[uint32]bool
	blockedBindings bool
	workerDirty     bool
}

func newShadowSession(ctx context.Context, mgr *ShadowManager, logger *zap.Logger, connID uint64) *shadowSession {
	cfg := mgr.Config()
	qLen := cfg.MaxConnQueueLen
	if qLen <= 0 {
		qLen = 256
	}
	childCtx, cancel := context.WithCancel(ctx)
	s := &shadowSession{
		mgr:                 mgr,
		logger:              logger,
		primaryPrepStmts:    make(map[uint32]*primaryPrepStmt),
		knownMaxTSTemplates: make(map[string]uint32),
		rng:                 rand.New(rand.NewPCG(connID+1, uint64(time.Now().UnixNano()))),
		taskCh:              make(chan shadowTask, qLen),
		cancelFunc:          cancel,
		psIDMapping:         make(map[uint32]uint32),
		psBlocked:           make(map[uint32]bool),
	}
	s.wg.RunWithRecover(func() {
		s.workerLoop(childCtx)
	}, nil, logger)
	return s
}

func (s *shadowSession) now() time.Time {
	if s.nowFunc != nil {
		return s.nowFunc()
	}
	return time.Now()
}

func (s *shadowSession) canAttemptResync() bool {
	if s.resyncPausedBy8146 || s.resyncPausedByBindings {
		return false
	}
	if !s.nextResyncAt.IsZero() && s.now().Before(s.nextResyncAt) {
		return false
	}
	return true
}

func (s *shadowSession) recordResyncBackoff() {
	if s.resyncBackoff <= 0 {
		s.resyncBackoff = resyncBackoffInitial
	} else {
		s.resyncBackoff = min(s.resyncBackoff*2, resyncBackoffMax)
	}
	s.nextResyncAt = s.now().Add(s.resyncBackoff)
}

func (s *shadowSession) clearResyncBackoff() {
	s.resyncBackoff = 0
	s.nextResyncAt = time.Time{}
}

func (s *shadowSession) Close() {
	if !s.closed.CompareAndSwap(false, true) {
		return
	}
	if s.cancelFunc != nil {
		s.cancelFunc()
	}
	// Proactively close any active shadow socket so an in-flight blocked read/write
	// aborts immediately instead of stalling client connection teardown until ExecTimeout.
	s.closeShadowSocket()
	s.wg.Wait()
	// Drain any queued tasks that were not consumed before shutdown so globalQueueBytes stays exact.
	for {
		select {
		case task := <-s.taskCh:
			s.releaseTaskBytes(task.byteSize)
		default:
			return
		}
	}
}

func shadowCmdLabel(cmd pnet.Command) string {
	switch cmd {
	case pnet.ComQuery:
		return "query"
	case pnet.ComStmtExecute:
		return "stmt_execute"
	case pnet.ComStmtPrepare:
		return "stmt_prepare"
	case pnet.ComStmtClose:
		return "stmt_close"
	case pnet.ComStmtReset:
		return "stmt_reset"
	case pnet.ComInitDB:
		return "init_db"
	case pnet.ComResetConnection:
		return "reset_connection"
	case pnet.ComChangeUser:
		return "change_user"
	default:
		return strings.ToLower(cmd.String())
	}
}

func (s *shadowSession) prepareCommand(
	cmd pnet.Command,
	request []byte,
	streamingForward bool,
	cp *CmdProcessor,
	backendIO pnet.PacketIO,
) shadowExecContext {
	ec := shadowExecContext{
		cmd:              cmd,
		cmdLabel:         shadowCmdLabel(cmd),
		request:          request,
		streamingForward: streamingForward,
	}
	cfg := s.mgr.Config()
	if !cfg.Enabled {
		if s.attached || !s.seenDisabled {
			s.seenDisabled = true
			s.resetPrimaryTracking()
			s.attached = false
			s.sessionDirtyNeedsResync = true
		}
		return ec
	}
	if s.seenDisabled {
		// Re-enabled after a disabled period during which primary session state
		// (USE, SET, PREPARE, temp tables) was not observed; force a fresh resync.
		s.seenDisabled = false
		s.sessionDirtyNeedsResync = true
	}
	ec.enabled = true

	// Sync explicit transaction status from authoritative MySQL server status flags.
	inTxn := cp.serverStatus&StatusInTrans != 0
	if !inTxn && s.inExplicitTxn {
		s.txnDirty = false
		s.cachedTxnTS = 0
		s.oneShotReadCommitted = false
		s.txReadTSActive = false
	}
	s.inExplicitTxn = inTxn

	if streamingForward {
		ec.classify = shadow.ClassifyResult{
			Class:         shadow.ShadowClassExclude,
			SkipReason:    shadow.SkipReasonStreamingLarge,
			MarksTxnDirty: s.inExplicitTxn,
		}
		return ec
	}

	opts := shadow.ClassifyOptions{
		SQLMode:          s.sqlMode,
		CurrentDB:        s.currentDB,
		IncludeExplain:   cfg.IncludeExplain,
		InExplicitTxn:    s.inExplicitTxn,
		TxnDirty:         s.txnDirty,
		AllowExplicitTxn: true,
	}

	switch cmd {
	case pnet.ComStmtExecute:
		stmtID, ok := shadow.ExtractExecuteStmtID(request)
		if !ok {
			ec.classify = shadow.ClassifyResult{Class: shadow.ShadowClassExclude, SkipReason: shadow.SkipReasonParseError}
			return ec
		}
		ec.primaryStmtID = stmtID
		ps := s.primaryPrepStmts[stmtID]
		if ps != nil && ps.numParams > 0 {
			// Always refresh lastBoundParamTypes even if this execution is later dropped or skipped.
			if pt, ok := shadow.ExtractParamTypes(request, ps.numParams); ok {
				ps.lastBoundParamTypes = pt
			}
		}
		if ps == nil {
			ec.classify = shadow.ClassifyResult{Class: shadow.ShadowClassExclude, SkipReason: shadow.SkipReasonUnpreparedStmt}
			return ec
		}
		if ps.disabled {
			ec.classify = shadow.ClassifyResult{Class: shadow.ShadowClassExclude, SkipReason: shadow.SkipReasonCursorOrLongData}
			return ec
		}
		ec.classify = s.mgr.Classifier().ClassifyPreparedExecute(request, ps.sql, opts)
		if ec.classify.SkipReason == shadow.SkipReasonCursorOrLongData {
			ps.disabled = true
		}
		ec.templateKey = fmt.Sprintf("ps:%d", stmtID)

	case pnet.ComStmtSendLongData:
		if stmtID, ok := shadow.ExtractExecuteStmtID(request); ok {
			if ps := s.primaryPrepStmts[stmtID]; ps != nil {
				ps.disabled = true
			}
		}
		ec.classify = s.mgr.Classifier().ClassifyCommand(cmd, request, opts)

	case pnet.ComStmtReset:
		if stmtID, ok := shadow.ExtractExecuteStmtID(request); ok {
			ec.primaryStmtID = stmtID
			if ps := s.primaryPrepStmts[stmtID]; ps != nil {
				ps.disabled = false
			}
		}
		ec.classify = s.mgr.Classifier().ClassifyCommand(cmd, request, opts)

	case pnet.ComStmtClose:
		if stmtID, ok := shadow.ExtractExecuteStmtID(request); ok {
			ec.primaryStmtID = stmtID
			delete(s.primaryPrepStmts, stmtID)
		}
		ec.classify = s.mgr.Classifier().ClassifyCommand(cmd, request, opts)

	default:
		ec.classify = s.mgr.Classifier().ClassifyCommand(cmd, request, opts)
		if cmd == pnet.ComQuery && ec.classify.IsSingleTablePointEq {
			ec.templateKey = "q:" + parser.Normalize(pnet.ParseQueryPacket(request[1:]), "ON")
		}
	}

	// Only install the streaming digest tap when this command is eligible for comparison
	// and at least one healthy shadow backend is available.
	if ec.classify.Class != shadow.ShadowClassCompare {
		return ec
	}
	if s.sessionPinned || s.sessionDirtyNeedsResync || s.resyncPausedBy8146 || s.resyncPausedByBindings ||
		s.workerNeedsResync.Load() || s.workerBlockedBindings.Load() {
		ec.skippedForResync = true
		return ec
	}
	if s.mgr.Pool() == nil || s.mgr.Pool().HealthyCount() == 0 {
		return ec
	}
	if cfg.SampleRate <= 0 || (cfg.SampleRate < 1.0 && s.rng.Float64() >= cfg.SampleRate) {
		ec.classify = shadow.ClassifyResult{Class: shadow.ShadowClassExclude, SkipReason: shadow.SkipReasonSampledOut}
		return ec
	}
	maxLen := shadow.MaxInnerRequestLen(s.maxAllowedPacket)
	if len(request) > maxLen {
		ec.classify = shadow.ClassifyResult{Class: shadow.ShadowClassExclude, SkipReason: shadow.SkipReasonStreamingLarge}
		return ec
	}

	protoMode := shadow.ProtoModeText
	if cmd == pnet.ComStmtExecute {
		protoMode = shadow.ProtoModeBinary
	}
	deprecateEOF := cp.capability&pnet.ClientDeprecateEOF != 0
	tap := shadow.NewPhysicalFrameTap(shadow.NewStreamDigestTap(protoMode, deprecateEOF))
	if setter, ok := backendIO.(pnet.ForwardTapSetter); ok {
		setter.SetForwardTap(tap)
		ec.tap = tap
	}
	return ec
}

func (s *shadowSession) finishCommand(
	ctx context.Context,
	ec shadowExecContext,
	primaryErr error,
	prepareStmtID uint32,
	prepareNumParams uint16,
	mgr *BackendConnManager,
	backendIO pnet.PacketIO,
) {
	if setter, ok := backendIO.(pnet.ForwardTapSetter); ok {
		setter.SetForwardTap(nil)
	}
	if !ec.enabled {
		return
	}
	// Do not touch backendIO on non-MySQL transport failures.
	if primaryErr != nil && !pnet.IsMySQLError(primaryErr) {
		return
	}

	// Refresh transaction state after primary execution.
	// On COMMIT/ROLLBACK AND CHAIN, EndsTxn clears txnDirty/cachedTxnTS while
	// StatusInTrans keeps inExplicitTxn=true for the chained transaction.
	prevInTxn := s.inExplicitTxn
	inTxn := mgr.cmdProcessor.serverStatus&StatusInTrans != 0
	if !inTxn || ec.classify.EndsTxn {
		s.txnDirty = false
		s.cachedTxnTS = 0
	}
	if (!inTxn && prevInTxn) || ec.classify.EndsTxn {
		s.oneShotReadCommitted = false
		s.txReadTSActive = false
	}
	if primaryErr != nil {
		// ERR packets carry no MySQL server_status flags, so an implicit rollback under
		// autocommit=0 cannot be detected from StatusInTrans; clear cachedTxnTS conservatively.
		s.cachedTxnTS = 0
	}
	s.inExplicitTxn = inTxn
	if s.inExplicitTxn && ec.classify.MarksTxnDirty {
		s.txnDirty = true
	}

	if ec.classify.ResetsSession && primaryErr == nil {
		wasBlockedOrDirty := s.resyncPausedByBindings || s.resyncPausedBy8146 || s.sessionDirtyNeedsResync || s.sessionPinned
		s.resetPrimaryTracking()
		if wasBlockedOrDirty {
			s.sessionDirtyNeedsResync = true
		}
	}

	if primaryErr == nil {
		if ec.cmd == pnet.ComInitDB && len(ec.request) > 1 {
			newDB := pnet.ParseQueryPacket(ec.request[1:])
			if newDB != s.currentDB {
				s.currentDB = newDB
				clear(s.knownMaxTSTemplates)
			}
		} else if ec.cmd == pnet.ComQuery && ec.classify.StmtKind == "use" {
			s.observeUseStatement(pnet.ParseQueryPacket(ec.request[1:]))
		}
		if ec.classify.StmtKind == "ddl" || ec.classify.StmtKind == "write_admin" {
			clear(s.knownMaxTSTemplates)
			if s.resyncPausedByBindings && ec.cmd == pnet.ComQuery && len(ec.request) > 1 {
				if strings.Contains(strings.ToUpper(pnet.ParseQueryPacket(ec.request[1:])), "BINDING") {
					s.resyncPausedByBindings = false
					s.clearResyncBackoff()
				}
			}
		}
	}
	if s.currentDB == "" && mgr.authenticator != nil && mgr.authenticator.dbname != "" {
		s.currentDB = mgr.authenticator.dbname
	}

	if ec.cmd == pnet.ComStmtPrepare && primaryErr == nil && prepareStmtID > 0 {
		s.primaryPrepStmts[prepareStmtID] = &primaryPrepStmt{
			sql:       pnet.ParseQueryPacket(ec.request[1:]),
			numParams: int(prepareNumParams),
		}
	}
	var skipShadowSet, forceShadowAutocommit bool
	if primaryErr == nil && (ec.classify.StmtKind == "set" || ec.classify.StmtKind == "set_side_effect" || ec.classify.StmtKind == "set_mixed_global") {
		if ec.cmd == pnet.ComQuery {
			skipShadowSet, forceShadowAutocommit = s.observeSetStatement(pnet.ParseQueryPacket(ec.request[1:]))
		} else if ec.cmd == pnet.ComStmtExecute {
			if ps := s.primaryPrepStmts[ec.primaryStmtID]; ps != nil {
				skipShadowSet, forceShadowAutocommit = s.observeSetStatement(ps.sql)
			}
		}
	}

	// Consume worker-side resync / backoff / bindings feedback before deciding resync eligibility.
	now := s.now()
	if !s.lastSyncFailAt.IsZero() && now.Sub(s.lastSyncFailAt) > resyncBackoffMax {
		s.syncFailStreak = 0
	}
	if s.resyncGen > 0 && s.workerResyncSucceededGen.Load() == s.resyncGen && s.syncFailStreak <= 1 {
		s.clearResyncBackoff()
	}
	if s.workerBlockedBindings.Swap(false) {
		s.resyncPausedByBindings = true
		s.sessionDirtyNeedsResync = true
	}
	resyncFailed := s.workerResyncFailed.Swap(false)
	if resyncFailed {
		s.recordResyncBackoff()
		s.sessionDirtyNeedsResync = true
	}
	if s.workerNeedsResync.Swap(false) {
		s.sessionDirtyNeedsResync = true
		if !resyncFailed {
			// Back off on repeated state-sync failures (e.g. a SET the shadow backend
			// consistently rejects) so they do not trigger unbounded SHOW SESSION_STATES RTTs.
			s.lastSyncFailAt = now
			s.syncFailStreak++
			if s.syncFailStreak > 1 {
				s.recordResyncBackoff()
			}
		}
	}

	// Pinning statements (temp table, LOCK TABLES, advisory lock, user-var assignment).
	if ec.classify.Class == shadow.ShadowClassPinSession {
		if !s.sessionPinned {
			s.pinRecoverableAtTxn = ec.classify.PinRecoverableAtTxn
		} else if !ec.classify.PinRecoverableAtTxn {
			s.pinRecoverableAtTxn = false
		}
		s.sessionPinned = true
		if ec.classify.MayUnpinSession {
			s.tryUnpinAtTxn = true
			s.resyncPausedBy8146 = false
			s.clearResyncBackoff()
		}
		s.mgr.Stats().RecordRequest(ec.cmdLabel, shadow.ActionPinned)
		// If this pin is recoverable at a transaction boundary (e.g. autocommit SELECT @v := 1
		// or RELEASE_LOCK) and we are already at finishedTxn(), resync immediately so the very
		// next read is shadowed without skipping a round.
		if (s.pinRecoverableAtTxn || s.tryUnpinAtTxn) && mgr.cmdProcessor.finishedTxn() && s.mgr.Pool() != nil && s.mgr.Pool().HealthyCount() > 0 {
			s.tryAttachOrResync(mgr, backendIO)
		}
		return
	}

	if ec.classify.MayUnpinSession {
		s.tryUnpinAtTxn = true
		s.resyncPausedBy8146 = false
		s.clearResyncBackoff()
	}

	// Check whether worker requested resync or session is eligible to unpin/resync at txn boundary.
	resyncedThisCmd := false
	needResync := s.sessionDirtyNeedsResync || (s.sessionPinned && (s.pinRecoverableAtTxn || s.tryUnpinAtTxn))
	if needResync && mgr.cmdProcessor.finishedTxn() && s.mgr.Pool() != nil && s.mgr.Pool().HealthyCount() > 0 {
		resyncedThisCmd = s.tryAttachOrResync(mgr, backendIO)
	}

	switch ec.classify.Class {
	case shadow.ShadowClassExclude:
		s.mgr.Stats().RecordSkip(ec.cmdLabel, ec.classify.SkipReason)
		return

	case shadow.ShadowClassStateSync:
		if primaryErr != nil {
			return
		}
		if resyncedThisCmd {
			// SHOW SESSION_STATES already ran after this primary command and captured its
			// state change (e.g. SET @a = @a + 1 or COM_STMT_PREPARE); do not also enqueue
			// taskStateSync or non-idempotent mutations would apply twice.
			return
		}
		// tidb-rs executes each COM_SHADOW_EXEC at the primary's pinned read_ts outside
		// any local explicit transaction and requires autocommit=1 on the shadow session.
		// Transaction boundaries are tracked locally on the primary via StatusInTrans and
		// StartsTxn/EndsTxn, so BEGIN/COMMIT/ROLLBACK and pure SET autocommit are never
		// forwarded to the shadow backend.
		if ec.classify.StartsTxn || ec.classify.EndsTxn || skipShadowSet {
			return
		}
		if s.sessionPinned || s.sessionDirtyNeedsResync || s.resyncPausedBy8146 || s.resyncPausedByBindings {
			return
		}
		if !s.attached {
			// Lazily attach on COM_STMT_PREPARE (so psIDMapping is initialized before
			// subsequent COM_STMT_EXECUTE, e.g. inside BEGIN ... COMMIT). Plain SET/USE
			// before any shadowable read does not open a shadow connection; the first
			// ShadowClassCompare or COM_STMT_PREPARE captures all prior state via
			// SHOW SESSION_STATES -> SET SESSION_STATES.
			if ec.cmd == pnet.ComStmtPrepare {
				if mgr.cmdProcessor.finishedTxn() && s.mgr.Pool() != nil && s.mgr.Pool().HealthyCount() > 0 {
					s.tryAttachOrResync(mgr, backendIO)
				} else {
					s.sessionDirtyNeedsResync = true
				}
			}
			return
		}
		stmtID := ec.primaryStmtID
		if ec.cmd == pnet.ComStmtPrepare {
			stmtID = prepareStmtID
		}
		task := shadowTask{
			kind:              taskStateSync,
			enqueuedAt:        time.Now(),
			cmd:               ec.cmd,
			request:           slices.Clone(ec.request),
			primaryStmtID:     stmtID,
			forceAutocommitOn: forceShadowAutocommit,
		}
		if dropReason := s.enqueue(task); dropReason != "" {
			s.sessionDirtyNeedsResync = true
			s.mgr.Stats().RecordDrop(dropReason)
		} else {
			s.mgr.Stats().RecordRequest(ec.cmdLabel, shadow.ActionStateSynced)
		}
		return

	case shadow.ShadowClassCompare:
		if s.sessionPinned || s.sessionDirtyNeedsResync || s.resyncPausedBy8146 || s.resyncPausedByBindings {
			s.mgr.Stats().RecordSkip(ec.cmdLabel, shadow.SkipReasonPinnedSession)
			return
		}
		if s.mgr.Pool() == nil || s.mgr.Pool().HealthyCount() == 0 {
			s.mgr.Stats().RecordDrop(shadow.DropReasonNoBackend)
			return
		}
		if ec.tap == nil {
			if ec.skippedForResync {
				s.mgr.Stats().RecordSkip(ec.cmdLabel, shadow.SkipReasonPinnedSession)
			} else {
				s.mgr.Stats().RecordSkip(ec.cmdLabel, shadow.SkipReasonUnsupportedCmd)
			}
			return
		}
		if !ec.tap.Tap().Complete() {
			s.mgr.Stats().RecordSkip(ec.cmdLabel, shadow.SkipReasonUnsupportedCmd)
			return
		}

		digest := ec.tap.Tap().Digest()
		cfg := s.mgr.Config()
		provider := s.mgr.tsProvider(cfg)
		isErr := primaryErr != nil || digest.ResultKind == shadow.ResultKindERR
		isExplain := ec.classify.StmtKind == "explain"
		effectiveRC := s.isReadCommitted || s.oneShotReadCommitted
		// Go applies tidb_snapshot and SET TRANSACTION READ ONLY AS OF TIMESTAMP inside
		// explicit transactions, but ignores tidb_read_staleness inside explicit transactions.
		hasActiveSnapshot := s.tidbSnapshot != "" || s.txReadTSActive
		hasActiveStaleRead := hasActiveSnapshot || (!s.inExplicitTxn && s.tidbReadStaleness != "")
		staleReadUnknown := s.snapshotUnknown || (!s.inExplicitTxn && s.stalenessUnknown)

		var knownMaxTS bool
		var maxTSKey string
		if ec.templateKey != "" && !hasActiveStaleRead && !staleReadUnknown {
			maxTSKey = s.currentDB + "\x00" + ec.templateKey
			if count, ok := s.knownMaxTSTemplates[maxTSKey]; ok {
				count++
				s.knownMaxTSTemplates[maxTSKey] = count
				if count%maxTSTemplateReverifyInterval != 0 {
					knownMaxTS = true
				}
			}
		}

		meta := &shadow.StmtExecMeta{
			WarningCount:           digest.WarningCount,
			IsError:                isErr,
			IsExplain:              isExplain,
			HasCalcFoundRows:       ec.classify.HasCalcFoundRows,
			InExplicitTxn:          s.inExplicitTxn,
			IsReadCommitted:        effectiveRC,
			IsolationUnknown:       s.isolationUnknown,
			HasSnapshotOrStaleRead: hasActiveStaleRead,
			StaleReadUnknown:       staleReadUnknown,
			CachedTxnTS:            s.cachedTxnTS,
			IsSingleTablePointEq:   ec.classify.IsSingleTablePointEq && !hasActiveStaleRead && !staleReadUnknown,
			KnownMaxTSTemplate:     knownMaxTS,
			QueryLastQueryInfo: func(_ context.Context) (string, error) {
				return queryLastQueryInfoOnPrimary(mgr.cmdProcessor, backendIO)
			},
		}
		tsRes := provider.AfterPrimaryExec(ctx, meta, 0)
		if tsRes.SkipReason != "" {
			s.mgr.Stats().RecordSkip(ec.cmdLabel, tsRes.SkipReason)
			return
		}
		if !s.inExplicitTxn && !isErr && !isExplain && s.txReadTSActive && tsRes.ReadTS > 0 {
			// SET TRANSACTION READ ONLY AS OF TIMESTAMP (tx_read_ts) is one-shot for the
			// next transaction; Go consumes and clears it when an autocommit KV read finishes.
			s.txReadTSActive = false
		}
		if !isErr && !isExplain && maxTSKey != "" && ec.classify.IsSingleTablePointEq && !hasActiveStaleRead && !staleReadUnknown {
			if meta.ObservedMaxTS {
				if _, exists := s.knownMaxTSTemplates[maxTSKey]; !exists && len(s.knownMaxTSTemplates) < maxKnownMaxTSTemplates {
					s.knownMaxTSTemplates[maxTSKey] = 1
				}
			} else if !knownMaxTS {
				delete(s.knownMaxTSTemplates, maxTSKey)
			}
		}
		if !isErr && !isExplain && meta.ObservedPinnedTS > 0 && s.inExplicitTxn && !effectiveRC && !s.isolationUnknown && !hasActiveStaleRead && !staleReadUnknown && s.cachedTxnTS == 0 {
			s.cachedTxnTS = meta.ObservedPinnedTS
		}

		// Lazy attach on first shadowed read at a clean transaction boundary.
		if !s.attached {
			if !mgr.cmdProcessor.finishedTxn() {
				s.sessionDirtyNeedsResync = true
				s.mgr.Stats().RecordSkip(ec.cmdLabel, shadow.SkipReasonExplicitTxn)
				return
			}
			if !s.tryAttachOrResync(mgr, backendIO) {
				s.mgr.Stats().RecordSkip(ec.cmdLabel, shadow.SkipReasonPinnedSession)
				return
			}
		}

		var flags uint8
		if tsRes.Pinned {
			flags |= shadow.FlagTsPinned
		}
		if s.inExplicitTxn {
			flags |= shadow.FlagInExplicitTxn
		}
		switch tsRes.TsSource {
		case shadow.TsSourceUnpinnedFresh:
			flags |= shadow.FlagTsSourceUnpinnedFresh
		case shadow.TsSourcePdInjected:
			flags |= shadow.FlagTsSourcePdInjected
		}

		task := shadowTask{
			kind:             taskCompare,
			enqueuedAt:       time.Now(),
			cmd:              ec.cmd,
			request:          slices.Clone(ec.request),
			primaryStmtID:    ec.primaryStmtID,
			maxAllowedPacket: s.maxAllowedPacket,
			flags:            flags,
			readTS:           tsRes.ReadTS,
			digest:           digest,
		}
		if ec.cmd == pnet.ComStmtExecute {
			if ps := s.primaryPrepStmts[ec.primaryStmtID]; ps != nil {
				task.numParams = ps.numParams
				task.cachedParamTypes = slices.Clone(ps.lastBoundParamTypes)
			}
		}

		if dropReason := s.enqueue(task); dropReason != "" {
			s.mgr.Stats().RecordDrop(dropReason)
		} else {
			s.mgr.Stats().RecordRequest(ec.cmdLabel, shadow.ActionShadowed)
		}
	}
}

func (s *shadowSession) resetPrimaryTracking() {
	clear(s.primaryPrepStmts)
	clear(s.knownMaxTSTemplates)
	s.inExplicitTxn = false
	s.txnDirty = false
	s.isReadCommitted = false
	s.oneShotReadCommitted = false
	s.txReadTSActive = false
	// After COM_RESET_CONNECTION / COM_CHANGE_USER, TiDB resets session isolation to the
	// global default (which may be READ COMMITTED); force the slow path until observed.
	s.isolationUnknown = true
	s.snapshotUnknown = false
	s.stalenessUnknown = false
	s.cachedTxnTS = 0
	s.currentDB = ""
	s.sqlMode = pmysql.ModeNone
	s.tidbSnapshot = ""
	s.tidbReadStaleness = ""
	s.sessionPinned = false
	s.pinRecoverableAtTxn = false
	s.tryUnpinAtTxn = false
	s.sessionDirtyNeedsResync = false
	s.resyncPausedBy8146 = false
	s.resyncPausedByBindings = false
	s.syncFailStreak = 0
	s.lastSyncFailAt = time.Time{}
	s.clearResyncBackoff()
}

func (s *shadowSession) observeUseStatement(sql string) {
	p := parser.New()
	p.SetSQLMode(s.sqlMode)
	stmts, _, err := p.ParseSQL(sql)
	if err != nil || len(stmts) != 1 {
		return
	}
	if u, ok := stmts[0].(*ast.UseStmt); ok {
		if u.DBName != s.currentDB {
			s.currentDB = u.DBName
			clear(s.knownMaxTSTemplates)
		}
	}
}

func extractSignedLiteral(expr ast.ExprNode) (string, bool) {
	if expr == nil {
		return "", false
	}
	if valExpr, ok := expr.(ast.ValueExpr); ok {
		return fmt.Sprint(valExpr.GetValue()), true
	}
	if u, ok := expr.(*ast.UnaryOperationExpr); ok {
		if valExpr, ok := u.V.(ast.ValueExpr); ok {
			switch u.Op {
			case opcode.Minus:
				return "-" + fmt.Sprint(valExpr.GetValue()), true
			case opcode.Plus:
				return fmt.Sprint(valExpr.GetValue()), true
			}
		}
	}
	return "", false
}

func (s *shadowSession) observeSetStatement(sql string) (skipShadowForward bool, forceShadowAutocommit bool) {
	p := parser.New()
	p.SetSQLMode(s.sqlMode)
	stmts, _, err := p.ParseSQL(sql)
	if err != nil || len(stmts) != 1 {
		return false, false
	}
	setStmt, ok := stmts[0].(*ast.SetStmt)
	if !ok {
		return false, false
	}
	hasAutocommit := false
	hasOtherVar := false
	for _, v := range setStmt.Variables {
		if v.IsGlobal {
			continue
		}
		name := strings.ToLower(v.Name)
		if name == "autocommit" && v.IsSystem {
			hasAutocommit = true
		} else {
			hasOtherVar = true
		}
		if !v.IsSystem || v.Value == nil {
			continue
		}
		if name != "autocommit" && name != "max_allowed_packet" {
			// Session system variable changes (e.g. tidb_isolation_read_engines, sql_mode,
			// optimizer switches) can change whether a single-table equality query plans as
			// a MaxTS PointGet; clear the per-session MaxTS template cache so the next
			// execution re-verifies via @@tidb_last_query_info.
			clear(s.knownMaxTSTemplates)
		}
		_, isDefault := v.Value.(*ast.DefaultExpr)
		switch name {
		case "tx_read_ts":
			if isDefault {
				s.txReadTSActive = false
				continue
			}
			if rawVal, ok := extractSignedLiteral(v.Value); ok {
				val := strings.TrimSpace(rawVal)
				s.txReadTSActive = val != "" && val != "0"
			} else {
				s.txReadTSActive = true
			}
		case "tx_isolation_one_shot":
			if isDefault {
				s.isolationUnknown = true
				continue
			}
			rawVal, ok := extractSignedLiteral(v.Value)
			if !ok {
				s.isolationUnknown = true
				continue
			}
			norm := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(rawVal), "-", " "))
			switch norm {
			case "READ COMMITTED":
				s.oneShotReadCommitted = true
				s.isolationUnknown = false
			case "REPEATABLE READ":
				s.oneShotReadCommitted = false
				s.isolationUnknown = false
			default:
				s.isolationUnknown = true
			}
		case "transaction_isolation", "tx_isolation":
			if isDefault {
				s.isolationUnknown = true
				continue
			}
			rawVal, ok := extractSignedLiteral(v.Value)
			if !ok {
				s.isolationUnknown = true
				continue
			}
			norm := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(rawVal), "-", " "))
			switch norm {
			case "READ COMMITTED":
				s.isReadCommitted = true
				s.isolationUnknown = false
			case "REPEATABLE READ":
				s.isReadCommitted = false
				s.isolationUnknown = false
			default:
				s.isolationUnknown = true
			}
		case "sql_mode":
			if rawVal, ok := extractSignedLiteral(v.Value); ok {
				if mode, err := pmysql.GetSQLMode(rawVal); err == nil {
					s.sqlMode = mode
				}
			}
		case "tidb_snapshot":
			if isDefault {
				s.tidbSnapshot = ""
				s.snapshotUnknown = false
				continue
			}
			rawVal, ok := extractSignedLiteral(v.Value)
			if !ok {
				s.snapshotUnknown = true
				continue
			}
			val := strings.TrimSpace(rawVal)
			if val != "" {
				// Go's setSnapshotTS returns early on empty string (and DEFAULT),
				// and only clears TxnReadTS when given a non-empty value (including '0').
				s.txReadTSActive = false
			}
			if val == "0" {
				val = ""
			}
			s.tidbSnapshot = val
			s.snapshotUnknown = false
		case "tidb_read_staleness":
			if isDefault {
				s.tidbReadStaleness = ""
				s.stalenessUnknown = false
				continue
			}
			rawVal, ok := extractSignedLiteral(v.Value)
			if !ok {
				s.stalenessUnknown = true
				continue
			}
			val := strings.TrimSpace(rawVal)
			if val == "0" || val == "-0" {
				val = ""
			}
			s.tidbReadStaleness = val
			s.stalenessUnknown = false
		case "max_allowed_packet":
			if rawVal, ok := extractSignedLiteral(v.Value); ok {
				if n, err := strconv.ParseUint(rawVal, 10, 64); err == nil && n > 0 {
					s.maxAllowedPacket = n
				}
			}
		}
	}
	if hasAutocommit && !hasOtherVar {
		return true, false
	}
	return false, hasAutocommit
}

func queryLastQueryInfoOnPrimary(cp *CmdProcessor, backendIO pnet.PacketIO) (string, error) {
	rs, _, err := cp.query(backendIO, shadow.SQLSelectLastQueryInfo)
	if err != nil {
		return "", err
	}
	if rs == nil || rs.RowNumber() == 0 {
		return "", errors.New("empty @@tidb_last_query_info result")
	}
	return rs.GetString(0, 0)
}

func (s *shadowSession) snapshotAuth(mgr *BackendConnManager) shadowAuthSnapshot {
	auth := mgr.authenticator
	var proxyHdr *proxyprotocol.Proxy
	if mgr.clientIO != nil {
		proxyHdr = mgr.clientIO.Proxy()
	}
	return shadowAuthSnapshot{
		user:              auth.user,
		dbname:            auth.dbname,
		attrs:             maps.Clone(auth.attrs),
		collation:         auth.collation,
		capability:        auth.capability,
		zstdLevel:         auth.zstdLevel,
		requireBackendTLS: auth.requireBackendTLS,
		proxyProtocol:     auth.proxyProtocol,
		proxyHeader:       proxyHdr,
		connBufferSize:    mgr.config.ConnBufferSize,
		dialTimeout:       mgr.config.DialTimeout,
	}
}

func (s *shadowSession) tryAttachOrResync(mgr *BackendConnManager, backendIO pnet.PacketIO) bool {
	if !s.canAttemptResync() {
		return false
	}
	s.resyncGen++
	gen := s.resyncGen
	statesJSON, token, err := mgr.querySessionStates(backendIO)
	if err != nil {
		var myErr *mysql.MyError
		if errors.As(err, &myErr) && myErr.Code == errCodeSessionStateFail {
			// Persistent non-migratable session state (e.g. temp table / advisory lock / LOCK TABLES):
			// pin and pause resync attempts until a statement that can lift the pin or reset the session runs.
			s.sessionPinned = true
			s.resyncPausedBy8146 = true
			s.mgr.Stats().RecordResync(shadow.ResyncResultSkipped8146)
			return false
		}
		s.recordResyncBackoff()
		s.mgr.Stats().RecordResync(shadow.ResyncResultFailed)
		return false
	}
	if len(token) == 0 {
		s.recordResyncBackoff()
		s.mgr.Stats().RecordResync(shadow.ResyncResultFailed)
		return false
	}

	// Refresh primary-side session metadata (current-db, sql_mode, stale-read sysvars,
	// prepared statements) from SessionStates so statements executed prior to attach or
	// during a pinned window stay synchronized with the classifier and TS provider.
	s.applyPrimarySessionStatesMeta(statesJSON)
	if ss, err := parseRawSessionStates(statesJSON); err == nil {
		for id, info := range ss.PreparedStmts {
			if info == nil {
				continue
			}
			ps := s.primaryPrepStmts[id]
			if ps == nil {
				ps = &primaryPrepStmt{sql: info.StmtText}
				s.primaryPrepStmts[id] = ps
			}
			if len(info.ParamTypes) > 0 {
				ps.numParams = len(info.ParamTypes) / 2
				ps.lastBoundParamTypes = slices.Clone(info.ParamTypes)
			}
		}
	}

	task := shadowTask{
		kind:          taskAttachOrResync,
		enqueuedAt:    time.Now(),
		resyncGen:     gen,
		sessionStates: statesJSON,
		sessionToken:  token,
		authSnap:      s.snapshotAuth(mgr),
	}
	if dropReason := s.enqueue(task); dropReason != "" {
		s.sessionDirtyNeedsResync = true
		s.recordResyncBackoff()
		s.mgr.Stats().RecordDrop(dropReason)
		return false
	}

	s.attached = true
	s.sessionDirtyNeedsResync = false
	s.sessionPinned = false
	s.pinRecoverableAtTxn = false
	s.tryUnpinAtTxn = false
	return true
}

func (s *shadowSession) enqueue(task shadowTask) string {
	if s.closed.Load() {
		return shadow.DropReasonQueueFull
	}
	cfg := s.mgr.Config()
	taskBytes := int64(len(task.request) + len(task.sessionStates) + len(task.sessionToken) + len(task.cachedParamTypes) + 256)
	task.byteSize = taskBytes

	// Check per-connection byte budget.
	if cfg.MaxConnQueueBytes > 0 && s.connQueueBytes.Load()+taskBytes > cfg.MaxConnQueueBytes {
		return shadow.DropReasonQueueFull
	}
	// Check global byte budget.
	if !s.mgr.tryReserveGlobalBytes(taskBytes, cfg.MaxTotalQueueBytes) {
		return shadow.DropReasonGlobalLimit
	}
	s.connQueueBytes.Add(taskBytes)

	select {
	case s.taskCh <- task:
		return ""
	default:
		s.releaseTaskBytes(taskBytes)
		return shadow.DropReasonQueueFull
	}
}

func (s *shadowSession) releaseTaskBytes(n int64) {
	if n > 0 {
		s.connQueueBytes.Add(-n)
		s.mgr.releaseGlobalBytes(n)
	}
}

func (s *shadowSession) workerLoop(ctx context.Context) {
	defer s.closeShadowConn()
	for {
		select {
		case <-ctx.Done():
			return
		case task := <-s.taskCh:
			s.runTask(ctx, task)
		}
	}
}

func (s *shadowSession) runTask(ctx context.Context, task shadowTask) {
	// Per-task panic recovery keeps workerLoop alive on malformed shadow replies and
	// guarantees queued byte reservations are always released.
	defer func() {
		if r := recover(); r != nil {
			s.logger.Warn("recovered panic in shadow worker task", zap.Any("recover", r))
			s.closeShadowConn()
			s.workerDirty = true
			s.workerResyncFailed.Store(true)
			s.workerNeedsResync.Store(true)
			s.mgr.Stats().RecordDrop(shadow.DropReasonExecError)
		}
		s.releaseTaskBytes(task.byteSize)
	}()
	s.handleTask(ctx, task)
}

func (s *shadowSession) handleTask(ctx context.Context, task shadowTask) {
	cfg := s.mgr.Config()
	if !cfg.Enabled {
		if s.shadowIO != nil {
			s.closeShadowConn()
			s.workerDirty = true
			s.workerNeedsResync.Store(true)
		}
		return
	}

	if task.kind == taskCompare && cfg.MaxQueueAge > 0 && time.Since(task.enqueuedAt) > cfg.MaxQueueAge {
		s.mgr.Stats().RecordDrop(shadow.DropReasonStaleAge)
		return
	}

	if !s.mgr.acquireSlot(ctx) {
		return
	}
	defer s.mgr.releaseSlot()

	switch task.kind {
	case taskAttachOrResync:
		s.execAttachOrResync(ctx, task, cfg)
	case taskStateSync:
		s.execStateSync(task, cfg)
	case taskCompare:
		s.execCompare(task, cfg)
	}
}

func (s *shadowSession) execAttachOrResync(ctx context.Context, task shadowTask, cfg config.ShadowConfig) {
	if s.shadowIO == nil {
		if err := s.connectShadow(ctx, task.authSnap, task.sessionToken, cfg); err != nil {
			s.logger.Debug("shadow backend connect failed", zap.Error(err))
			s.workerDirty = true
			s.workerResyncFailed.Store(true)
			s.workerNeedsResync.Store(true)
			s.mgr.Stats().RecordResync(shadow.ResyncResultFailed)
			return
		}
	} else {
		// In-place resync MUST send COM_RESET_CONNECTION (0x1f) before SET SESSION_STATES
		// so stale prepared statements and variables on the shadow connection are purged.
		if err := s.sendSimpleCmd(cfg.ExecTimeout, []byte{pnet.ComResetConnection.Byte()}); err != nil {
			s.logger.Debug("shadow COM_RESET_CONNECTION failed, reconnecting", zap.Error(err))
			s.closeShadowConn()
			if err := s.connectShadow(ctx, task.authSnap, task.sessionToken, cfg); err != nil {
				s.logger.Debug("shadow reconnect failed", zap.Error(err))
				s.workerDirty = true
				s.workerResyncFailed.Store(true)
				s.workerNeedsResync.Store(true)
				s.mgr.Stats().RecordResync(shadow.ResyncResultFailed)
				return
			}
		}
	}

	// Execute SET SESSION_STATES '<escaped>' on shadow connection.
	escaped := strings.ReplaceAll(task.sessionStates, "\\", "\\\\")
	escaped = strings.ReplaceAll(escaped, "'", "\\'")
	sql := fmt.Sprintf(sqlSetState, escaped)
	if err := s.sendSimpleCmd(cfg.ExecTimeout, pnet.MakeQueryPacket(sql)); err != nil {
		var myErr *mysql.MyError
		if errors.As(err, &myErr) && myErr.Code == errCodeNotSupportedYet && strings.Contains(myErr.Message, "bindings") {
			s.blockedBindings = true
			s.workerDirty = true
			s.workerBlockedBindings.Store(true)
			s.mgr.Stats().RecordResync(shadow.ResyncResultSkippedBindings)
			return
		}
		s.logger.Debug("shadow SET SESSION_STATES failed", zap.Error(err))
		s.closeShadowConn()
		s.workerDirty = true
		s.workerResyncFailed.Store(true)
		s.workerNeedsResync.Store(true)
		s.mgr.Stats().RecordResync(shadow.ResyncResultFailed)
		return
	}

	if sessionStatesHasAutocommitOff(task.sessionStates) {
		if err := s.sendSimpleCmd(cfg.ExecTimeout, pnet.MakeQueryPacket("SET SESSION autocommit = 1")); err != nil {
			s.logger.Debug("shadow restore autocommit=1 failed", zap.Error(err))
			s.closeShadowConn()
			s.workerDirty = true
			s.workerResyncFailed.Store(true)
			s.workerNeedsResync.Store(true)
			s.mgr.Stats().RecordResync(shadow.ResyncResultFailed)
			return
		}
	}

	s.blockedBindings = false
	s.workerDirty = false
	s.workerBlockedBindings.Store(false)
	s.workerNeedsResync.Store(false)
	s.workerResyncFailed.Store(false)
	s.workerResyncSucceededGen.Store(task.resyncGen)
	clear(s.psIDMapping)
	clear(s.psBlocked)
	if ss, err := parseRawSessionStates(task.sessionStates); err == nil {
		for id := range ss.PreparedStmts {
			s.psIDMapping[id] = id
		}
	}
	s.mgr.Stats().RecordResync(shadow.ResyncResultOK)
}

func (s *shadowSession) connectShadow(ctx context.Context, authSnap shadowAuthSnapshot, sessionToken string, cfg config.ShadowConfig) error {
	if s.mgr.Pool() == nil {
		return errors.New("no shadow backend pool")
	}
	be, ok := s.mgr.Pool().Acquire()
	if !ok {
		s.mgr.Stats().RecordDrop(shadow.DropReasonNoBackend)
		return errors.New("no healthy shadow backend")
	}

	dialTimeout := cfg.TokenVerifyTimeout
	if dialTimeout <= 0 {
		dialTimeout = authSnap.dialTimeout
	}
	if dialTimeout <= 0 {
		dialTimeout = 5 * time.Second
	}
	dialCtx, cancel := context.WithTimeout(ctx, dialTimeout)
	conn, err := s.mgr.dialContext(dialCtx, "tcp", be.Addr, be.ClusterName)
	cancel()
	if err != nil {
		s.mgr.Pool().Release(be.BackendID)
		return err
	}
	// Publish conn before handshake so Close() can abort a blocked handshake immediately.
	s.setShadowConn(conn)
	_ = conn.SetDeadline(time.Now().Add(dialTimeout))

	shadowIO := pnet.NewPacketIO(conn, s.logger.Named("shadow_io"), authSnap.connBufferSize, pnet.WithWrapError(ErrBackendConn))
	if err := s.handshakeShadow(shadowIO, authSnap, sessionToken, s.mgr.backendTLS()); err != nil {
		s.setShadowConn(nil)
		_ = shadowIO.Close()
		s.mgr.Pool().Release(be.BackendID)
		return err
	}
	_ = conn.SetDeadline(time.Time{})

	s.shadowIO = shadowIO
	s.shadowBackend = be
	s.hasShadowBE = true
	return nil
}

func (s *shadowSession) setShadowConn(conn net.Conn) {
	s.connMu.Lock()
	s.shadowConn = conn
	s.connMu.Unlock()
	if conn != nil && s.closed.Load() {
		_ = conn.Close()
	}
}

func (s *shadowSession) closeShadowSocket() {
	s.connMu.Lock()
	conn := s.shadowConn
	s.connMu.Unlock()
	if conn != nil {
		_ = conn.Close()
	}
}

func (s *shadowSession) setShadowDeadline(timeout time.Duration) {
	s.connMu.Lock()
	conn := s.shadowConn
	s.connMu.Unlock()
	if conn == nil {
		return
	}
	if timeout > 0 {
		_ = conn.SetDeadline(time.Now().Add(timeout))
	} else {
		_ = conn.SetDeadline(time.Time{})
	}
}

// parseShadowErrPacket parses a MySQL ERR packet from the shadow backend with strict
// bounds checks so a truncated/malformed shadow reply never panics in pnet.ParseErrorPacket.
func parseShadowErrPacket(data []byte) error {
	if len(data) < 3 {
		return mysql.ErrMalformPacket
	}
	if len(data) >= 4 && data[3] == '#' {
		if len(data) < 9 {
			return mysql.ErrMalformPacket
		}
		return pnet.ParseErrorPacket(data)
	}
	return &mysql.MyError{
		Code:    binary.LittleEndian.Uint16(data[1:3]),
		State:   "HY000",
		Message: string(data[3:]),
	}
}

// parseShadowInitialHandshake validates the minimum length and NUL terminators of an
// initial handshake packet from the shadow backend before calling pnet.ParseInitialHandshake.
func parseShadowInitialHandshake(data []byte) (*pnet.InitialHandshake, error) {
	if len(data) < 2 {
		return nil, mysql.ErrMalformPacket
	}
	nul := bytes.IndexByte(data[1:], 0)
	if nul < 0 {
		return nil, mysql.ErrMalformPacket
	}
	pos := 1 + nul + 1 + 4 + 8 + 1 + 2
	if len(data) < pos {
		return nil, mysql.ErrMalformPacket
	}
	if len(data) > pos {
		// Extended handshake: charset(1) + status(2) + cap_upper(2) + auth_len(1) + reserved(10) + salt2(13) + plugin\0.
		pluginStart := pos + 1 + 2 + 2 + 1 + 10 + 13
		if len(data) <= pluginStart || bytes.IndexByte(data[pluginStart:], 0) < 0 {
			return nil, mysql.ErrMalformPacket
		}
	}
	return pnet.ParseInitialHandshake(data), nil
}

func (s *shadowSession) handshakeShadow(shadowIO pnet.PacketIO, authSnap shadowAuthSnapshot, sessionToken string, backendTLS *tls.Config) error {
	if len(sessionToken) == 0 {
		return errors.New("empty session token")
	}
	if authSnap.proxyProtocol && authSnap.proxyHeader != nil {
		shadowIO.EnableProxyClient(authSnap.proxyHeader)
	}
	serverPkt, err := shadowIO.ReadPacket()
	if err != nil {
		return err
	}
	if len(serverPkt) == 0 {
		return mysql.ErrMalformPacket
	}
	if pnet.IsErrorPacket(serverPkt[0]) {
		return parseShadowErrPacket(serverPkt)
	}
	initHS, err := parseShadowInitialHandshake(serverPkt)
	if err != nil {
		return err
	}
	backendCap := initHS.Capability

	// Negotiate capabilities matching client + backend (with plugin auth for tidb_session_token).
	negotiated := (authSnap.capability & backendCap) | pnet.ClientPluginAuth
	enableTLS := false
	if authSnap.requireBackendTLS {
		if backendTLS == nil {
			return ErrProxyNoTLS
		}
		if backendCap&pnet.ClientSSL == 0 {
			return errors.New("shadow backend does not support TLS")
		}
		enableTLS = true
	} else if authSnap.capability&pnet.ClientSSL != 0 && backendCap&pnet.ClientSSL != 0 && backendTLS != nil {
		enableTLS = true
	}

	resp := &pnet.HandshakeResp{
		User:       authSnap.user,
		DB:         authSnap.dbname,
		Attrs:      authSnap.attrs,
		Collation:  authSnap.collation,
		AuthData:   hack.Slice(sessionToken),
		Capability: negotiated,
		AuthPlugin: pnet.AuthTiDBSessionToken,
		ZstdLevel:  authSnap.zstdLevel,
	}
	if len(resp.Attrs) > 0 {
		resp.Capability |= pnet.ClientConnectAttrs
	}
	if err := writeShadowAuthHandshake(shadowIO, backendTLS, resp, enableTLS); err != nil {
		return err
	}

	// Read auth result.
	pkt, err := shadowIO.ReadPacket()
	if err != nil {
		return err
	}
	if len(pkt) == 0 {
		return mysql.ErrMalformPacket
	}
	switch pkt[0] {
	case pnet.OKHeader.Byte():
		if err := setCompress(shadowIO, resp.Capability, authSnap.zstdLevel); err != nil {
			return err
		}
		s.shadowCap = resp.Capability
		return nil
	case pnet.ErrHeader.Byte():
		return parseShadowErrPacket(pkt)
	default:
		return mysql.ErrMalformPacket
	}
}

func writeShadowAuthHandshake(shadowIO pnet.PacketIO, backendTLS *tls.Config, resp *pnet.HandshakeResp, enableTLS bool) error {
	var pkt []byte
	if enableTLS {
		resp.Capability |= pnet.ClientSSL
		pkt = pnet.MakeHandshakeResponse(resp)
		if err := shadowIO.WritePacket(pkt[:32], true); err != nil {
			return err
		}
		tcfg := backendTLS.Clone()
		if host, _, err := net.SplitHostPort(shadowIO.RemoteAddr().String()); err == nil {
			tcfg.ServerName = host
		}
		if err := shadowIO.ClientTLSHandshake(tcfg); err != nil {
			return err
		}
	} else {
		resp.Capability &^= pnet.ClientSSL
		pkt = pnet.MakeHandshakeResponse(resp)
	}
	return shadowIO.WritePacket(pkt, true)
}

func (s *shadowSession) execStateSync(task shadowTask, cfg config.ShadowConfig) {
	if s.blockedBindings {
		s.mgr.Stats().RecordDrop(shadow.DropReasonSyncFailed)
		return
	}
	if s.workerDirty || s.shadowIO == nil {
		s.workerDirty = true
		s.workerNeedsResync.Store(true)
		s.mgr.Stats().RecordDrop(shadow.DropReasonSyncFailed)
		return
	}

	switch task.cmd {
	case pnet.ComChangeUser:
		// Close and force fresh attach via SHOW SESSION_STATES under the new user.
		s.closeShadowConn()
		clear(s.psIDMapping)
		clear(s.psBlocked)
		s.workerDirty = true
		s.workerNeedsResync.Store(true)
		return

	case pnet.ComResetConnection:
		clear(s.psIDMapping)
		clear(s.psBlocked)
		s.blockedBindings = false
		if err := s.sendSimpleCmd(cfg.ExecTimeout, task.request); err != nil {
			s.closeShadowConn()
			s.workerDirty = true
			s.workerNeedsResync.Store(true)
			s.mgr.Stats().RecordDrop(shadow.DropReasonSyncFailed)
		}
		return

	case pnet.ComStmtPrepare:
		s.execShadowPrepare(task, cfg.ExecTimeout)
		return

	case pnet.ComStmtClose:
		shadowID, ok := s.psIDMapping[task.primaryStmtID]
		delete(s.psIDMapping, task.primaryStmtID)
		delete(s.psBlocked, task.primaryStmtID)
		if !ok {
			return
		}
		rewritten, ok := shadow.RewriteStmtIDOnly(task.request, shadowID)
		if !ok {
			return
		}
		// COM_STMT_CLOSE receives no response packet from server.
		if err := s.writeNoReplyCmd(cfg.ExecTimeout, rewritten); err != nil {
			s.closeShadowConn()
			s.workerDirty = true
			s.workerNeedsResync.Store(true)
			s.mgr.Stats().RecordDrop(shadow.DropReasonSyncFailed)
		}
		return

	case pnet.ComStmtReset:
		shadowID, ok := s.psIDMapping[task.primaryStmtID]
		if !ok {
			return
		}
		rewritten, ok := shadow.RewriteStmtIDOnly(task.request, shadowID)
		if !ok {
			return
		}
		if err := s.sendSimpleCmd(cfg.ExecTimeout, rewritten); err != nil {
			s.closeShadowConn()
			s.workerDirty = true
			s.workerNeedsResync.Store(true)
			s.mgr.Stats().RecordDrop(shadow.DropReasonSyncFailed)
		}
		return

	default:
		if err := s.sendSimpleCmd(cfg.ExecTimeout, task.request); err != nil {
			if !pnet.IsMySQLError(err) {
				s.closeShadowConn()
			}
			// Mark worker-local state dirty immediately so any already-queued taskCompare
			// items behind this failed state sync are dropped until taskAttachOrResync succeeds.
			s.workerDirty = true
			s.workerNeedsResync.Store(true)
			s.mgr.Stats().RecordDrop(shadow.DropReasonSyncFailed)
			return
		}
		if task.forceAutocommitOn {
			if err := s.sendSimpleCmd(cfg.ExecTimeout, pnet.MakeQueryPacket("SET SESSION autocommit = 1")); err != nil {
				s.closeShadowConn()
				s.workerDirty = true
				s.workerNeedsResync.Store(true)
				s.mgr.Stats().RecordDrop(shadow.DropReasonSyncFailed)
			}
		}
	}
}

func (s *shadowSession) execShadowPrepare(task shadowTask, timeout time.Duration) {
	if s.shadowIO == nil {
		s.workerDirty = true
		s.workerNeedsResync.Store(true)
		return
	}
	if timeout > 0 {
		s.setShadowDeadline(timeout)
		defer s.setShadowDeadline(0)
	}
	s.shadowIO.ResetSequence()
	if err := s.shadowIO.WritePacket(task.request, true); err != nil {
		s.closeShadowConn()
		s.workerDirty = true
		s.workerNeedsResync.Store(true)
		s.mgr.Stats().RecordDrop(shadow.DropReasonSyncFailed)
		return
	}
	resp, err := s.shadowIO.ReadPacket()
	if err != nil || len(resp) == 0 {
		s.closeShadowConn()
		s.workerDirty = true
		s.workerNeedsResync.Store(true)
		s.mgr.Stats().RecordDrop(shadow.DropReasonSyncFailed)
		return
	}
	switch resp[0] {
	case pnet.ErrHeader.Byte():
		myErr := parseShadowErrPacket(resp)
		var mErr *mysql.MyError
		if errors.As(myErr, &mErr) && mErr.Code == errCodeNotSupportedYet {
			// Statement is not yet supported on tidb-rs; record per-stmt block without dirting session.
			s.psBlocked[task.primaryStmtID] = true
			return
		}
		if !pnet.IsMySQLError(myErr) {
			s.closeShadowConn()
		}
		s.workerDirty = true
		s.workerNeedsResync.Store(true)
		s.mgr.Stats().RecordDrop(shadow.DropReasonSyncFailed)
	case pnet.OKHeader.Byte():
		if len(resp) < 9 {
			s.closeShadowConn()
			s.workerDirty = true
			s.workerNeedsResync.Store(true)
			s.mgr.Stats().RecordDrop(shadow.DropReasonSyncFailed)
			return
		}
		shadowID := binary.LittleEndian.Uint32(resp[1:5])
		numCols := binary.LittleEndian.Uint16(resp[5:7])
		numParams := binary.LittleEndian.Uint16(resp[7:9])
		expected := int(numCols) + int(numParams)
		if s.shadowCap&pnet.ClientDeprecateEOF == 0 {
			if numCols > 0 {
				expected++
			}
			if numParams > 0 {
				expected++
			}
		}
		for range expected {
			if _, err := s.shadowIO.ReadPacket(); err != nil {
				s.closeShadowConn()
				s.workerDirty = true
				s.workerNeedsResync.Store(true)
				s.mgr.Stats().RecordDrop(shadow.DropReasonSyncFailed)
				return
			}
		}
		s.psIDMapping[task.primaryStmtID] = shadowID
	default:
		s.closeShadowConn()
		s.workerDirty = true
		s.workerNeedsResync.Store(true)
		s.mgr.Stats().RecordDrop(shadow.DropReasonSyncFailed)
	}
}

func (s *shadowSession) execCompare(task shadowTask, cfg config.ShadowConfig) {
	if s.blockedBindings {
		s.mgr.Stats().RecordSkip(shadowCmdLabel(task.cmd), shadow.SkipReasonPinnedSession)
		return
	}
	if s.workerDirty {
		s.workerNeedsResync.Store(true)
		s.mgr.Stats().RecordDrop(shadow.DropReasonSyncFailed)
		return
	}
	if s.shadowIO == nil {
		s.workerNeedsResync.Store(true)
		s.mgr.Stats().RecordDrop(shadow.DropReasonNoBackend)
		return
	}

	innerFrame := task.request
	if task.cmd == pnet.ComStmtExecute {
		if s.psBlocked[task.primaryStmtID] {
			s.mgr.Stats().RecordSkip(shadowCmdLabel(task.cmd), shadow.SkipReasonBlockedPrepared)
			return
		}
		shadowID, ok := s.psIDMapping[task.primaryStmtID]
		if !ok {
			s.workerDirty = true
			s.workerNeedsResync.Store(true)
			s.mgr.Stats().RecordDrop(shadow.DropReasonSyncFailed)
			return
		}
		rewritten, ok := shadow.RewriteStmtExecute(task.request, shadowID, task.numParams, task.cachedParamTypes)
		if !ok {
			s.workerDirty = true
			s.workerNeedsResync.Store(true)
			s.mgr.Stats().RecordDrop(shadow.DropReasonSyncFailed)
			return
		}
		if len(rewritten) > shadow.MaxInnerRequestLen(task.maxAllowedPacket) {
			s.mgr.Stats().RecordSkip(shadowCmdLabel(task.cmd), shadow.SkipReasonStreamingLarge)
			return
		}
		innerFrame = rewritten
	}

	if len(innerFrame) < 1 {
		return
	}
	pkt := shadow.EncodeShadowExecPacket(task.flags, task.readTS, task.digest, innerFrame[0], innerFrame[1:])
	if err := s.sendSimpleCmd(cfg.ExecTimeout, pkt); err != nil {
		if !pnet.IsMySQLError(err) {
			s.closeShadowConn()
			s.workerDirty = true
			s.workerNeedsResync.Store(true)
		} else {
			s.logger.Debug("shadow COM_SHADOW_EXEC returned mysql error", zap.Error(err))
		}
		s.mgr.Stats().RecordDrop(shadow.DropReasonExecError)
	}
}

func (s *shadowSession) sendSimpleCmd(timeout time.Duration, pkt []byte) error {
	if s.shadowIO == nil {
		return errors.New("shadow connection not established")
	}
	if timeout > 0 {
		s.setShadowDeadline(timeout)
		defer s.setShadowDeadline(0)
	}
	s.shadowIO.ResetSequence()
	if err := s.shadowIO.WritePacket(pkt, true); err != nil {
		return err
	}
	resp, err := s.shadowIO.ReadPacket()
	if err != nil {
		return err
	}
	if len(resp) == 0 {
		return mysql.ErrMalformPacket
	}
	switch resp[0] {
	case pnet.OKHeader.Byte(), pnet.EOFHeader.Byte():
		return nil
	case pnet.ErrHeader.Byte():
		return parseShadowErrPacket(resp)
	default:
		// Unexpected ResultSet response (should not happen for state sync / COM_SHADOW_EXEC).
		return s.drainUnexpectedResultSet()
	}
}

func (s *shadowSession) drainUnexpectedResultSet() error {
	deprecateEOF := s.shadowCap&pnet.ClientDeprecateEOF != 0
	for {
		pkt, err := s.shadowIO.ReadPacket()
		if err != nil {
			return err
		}
		if len(pkt) == 0 {
			return mysql.ErrMalformPacket
		}
		if pnet.IsErrorPacket(pkt[0]) {
			return parseShadowErrPacket(pkt)
		}
		if !deprecateEOF && pnet.IsEOFPacket(pkt[0], len(pkt)) {
			// Wait for second EOF if this was column-end EOF.
			for {
				pkt2, err := s.shadowIO.ReadPacket()
				if err != nil {
					return err
				}
				if len(pkt2) == 0 {
					return mysql.ErrMalformPacket
				}
				if pnet.IsErrorPacket(pkt2[0]) {
					return parseShadowErrPacket(pkt2)
				}
				if pnet.IsEOFPacket(pkt2[0], len(pkt2)) {
					return nil
				}
			}
		}
		if deprecateEOF && pnet.IsResultSetOKPacket(pkt[0], len(pkt)) {
			return nil
		}
	}
}

func (s *shadowSession) writeNoReplyCmd(timeout time.Duration, pkt []byte) error {
	if s.shadowIO == nil {
		return errors.New("shadow connection not established")
	}
	if timeout > 0 {
		s.setShadowDeadline(timeout)
		defer s.setShadowDeadline(0)
	}
	s.shadowIO.ResetSequence()
	return s.shadowIO.WritePacket(pkt, true)
}

func (s *shadowSession) closeShadowConn() {
	s.connMu.Lock()
	s.shadowConn = nil
	s.connMu.Unlock()
	if s.shadowIO != nil {
		_ = s.shadowIO.Close()
		s.shadowIO = nil
	}
	if s.hasShadowBE && s.mgr.Pool() != nil {
		s.mgr.Pool().Release(s.shadowBackend.BackendID)
		s.hasShadowBE = false
	}
}

func parseRawSessionStates(rawJSON string) (sessionstates.SessionStates, error) {
	escaped := strings.ReplaceAll(rawJSON, "\\", "\\\\")
	escaped = strings.ReplaceAll(escaped, "'", "\\'")
	return sessionstates.ParseFromSetSessionStatesSQL(fmt.Sprintf(sqlSetState, escaped))
}

func (s *shadowSession) applyPrimarySessionStatesMeta(rawJSON string) {
	var parsed struct {
		CurrentDB string            `json:"current-db"`
		SysVars   map[string]string `json:"sys-vars"`
	}
	if err := json.Unmarshal([]byte(rawJSON), &parsed); err != nil {
		return
	}
	if parsed.CurrentDB != "" && parsed.CurrentDB != s.currentDB {
		s.currentDB = parsed.CurrentDB
		clear(s.knownMaxTSTemplates)
	}
	if rawMode, ok := parsed.SysVars["sql_mode"]; ok {
		if mode, err := pmysql.GetSQLMode(rawMode); err == nil {
			s.sqlMode = mode
		}
	}
	if iso, ok := parsed.SysVars["transaction_isolation"]; ok {
		norm := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(iso), "-", " "))
		switch norm {
		case "READ COMMITTED":
			s.isReadCommitted = true
			s.isolationUnknown = false
		case "REPEATABLE READ":
			s.isReadCommitted = false
			s.isolationUnknown = false
		}
	}
	if snap, ok := parsed.SysVars["tidb_snapshot"]; ok {
		v := strings.TrimSpace(snap)
		if v == "0" {
			v = ""
		}
		s.tidbSnapshot = v
		s.snapshotUnknown = false
	} else {
		s.tidbSnapshot = ""
		s.snapshotUnknown = false
	}
	if stale, ok := parsed.SysVars["tidb_read_staleness"]; ok {
		v := strings.TrimSpace(stale)
		if v == "0" || v == "-0" {
			v = ""
		}
		s.tidbReadStaleness = v
		s.stalenessUnknown = false
	} else {
		s.tidbReadStaleness = ""
		s.stalenessUnknown = false
	}
}

func sessionStatesHasAutocommitOff(rawJSON string) bool {
	var parsed struct {
		SysVars map[string]string `json:"sys-vars"`
	}
	if err := json.Unmarshal([]byte(rawJSON), &parsed); err != nil {
		return false
	}
	v, ok := parsed.SysVars["autocommit"]
	if !ok {
		return false
	}
	v = strings.TrimSpace(v)
	return v == "0" || strings.EqualFold(v, "off")
}
