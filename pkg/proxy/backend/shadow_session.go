// Copyright 2026 PingCAP, Inc.
// SPDX-License-Identifier: Apache-2.0

package backend

import (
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
	"sync/atomic"
	"time"

	"github.com/go-mysql-org/go-mysql/mysql"
	"github.com/pingcap/tidb/pkg/parser"
	"github.com/pingcap/tidb/pkg/parser/ast"
	pmysql "github.com/pingcap/tidb/pkg/parser/mysql"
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
	maxKnownMaxTSTemplates  = 256
	errCodeSessionStateFail = 8146
	errCodeNotSupportedYet  = 1235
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
	inExplicitTxn           bool
	txnDirty                bool
	isReadCommitted         bool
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
	primaryPrepStmts        map[uint32]*primaryPrepStmt
	knownMaxTSTemplates     map[string]struct{}
	rng                     *rand.Rand

	// Cross-goroutine coordination (lock-free):
	workerNeedsResync atomic.Bool
	connQueueBytes    atomic.Int64
	taskCh            chan shadowTask
	cancelFunc        context.CancelFunc
	wg                waitgroup.WaitGroup
	closed            atomic.Bool

	// Worker-side state (accessed exclusively by workerLoop):
	shadowConn      net.Conn
	shadowIO        pnet.PacketIO
	shadowBackend   observer.ShadowBackend
	hasShadowBE     bool
	shadowCap       pnet.Capability
	psIDMapping     map[uint32]uint32
	psBlocked       map[uint32]bool
	blockedBindings bool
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
		knownMaxTSTemplates: make(map[string]struct{}),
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

func (s *shadowSession) Close() {
	if !s.closed.CompareAndSwap(false, true) {
		return
	}
	if s.cancelFunc != nil {
		s.cancelFunc()
	}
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
		return ec
	}
	ec.enabled = true

	// Sync explicit transaction status from authoritative MySQL server status flags.
	inTxn := cp.serverStatus&StatusInTrans != 0
	if !inTxn && s.inExplicitTxn {
		s.txnDirty = false
		s.cachedTxnTS = 0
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
	if s.sessionPinned || s.sessionDirtyNeedsResync || s.workerNeedsResync.Load() {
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
	inTxn := mgr.cmdProcessor.serverStatus&StatusInTrans != 0
	if !inTxn || ec.classify.EndsTxn {
		s.txnDirty = false
		s.cachedTxnTS = 0
	}
	s.inExplicitTxn = inTxn
	if s.inExplicitTxn && ec.classify.MarksTxnDirty {
		s.txnDirty = true
	}

	if ec.classify.ResetsSession && primaryErr == nil {
		s.resetPrimaryTracking()
	}

	if primaryErr == nil {
		if ec.cmd == pnet.ComInitDB && len(ec.request) > 1 {
			s.currentDB = pnet.ParseQueryPacket(ec.request[1:])
		} else if ec.cmd == pnet.ComQuery && ec.classify.StmtKind == "use" {
			s.observeUseStatement(pnet.ParseQueryPacket(ec.request[1:]))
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
	if ec.cmd == pnet.ComQuery && primaryErr == nil && (ec.classify.StmtKind == "set" || ec.classify.StmtKind == "set_side_effect") {
		skipShadowSet, forceShadowAutocommit = s.observeSetStatement(pnet.ParseQueryPacket(ec.request[1:]))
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
	}

	// Check whether worker requested resync or session is eligible to unpin/resync at txn boundary.
	if s.workerNeedsResync.Swap(false) {
		s.sessionDirtyNeedsResync = true
	}
	needResync := s.sessionDirtyNeedsResync || (s.sessionPinned && (s.pinRecoverableAtTxn || s.tryUnpinAtTxn))
	if needResync && mgr.cmdProcessor.finishedTxn() && s.mgr.Pool() != nil && s.mgr.Pool().HealthyCount() > 0 {
		s.tryAttachOrResync(mgr, backendIO)
	}

	switch ec.classify.Class {
	case shadow.ShadowClassExclude:
		s.mgr.Stats().RecordSkip(ec.cmdLabel, ec.classify.SkipReason)
		return

	case shadow.ShadowClassStateSync:
		if primaryErr != nil {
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
		if s.sessionPinned || s.sessionDirtyNeedsResync {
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
		if s.sessionPinned || s.sessionDirtyNeedsResync {
			s.mgr.Stats().RecordSkip(ec.cmdLabel, shadow.SkipReasonPinnedSession)
			return
		}
		if s.mgr.Pool() == nil || s.mgr.Pool().HealthyCount() == 0 {
			s.mgr.Stats().RecordDrop(shadow.DropReasonNoBackend)
			return
		}
		if ec.tap == nil || !ec.tap.Tap().Complete() {
			s.mgr.Stats().RecordSkip(ec.cmdLabel, shadow.SkipReasonUnsupportedCmd)
			return
		}

		digest := ec.tap.Tap().Digest()
		cfg := s.mgr.Config()
		provider := s.mgr.tsProvider(cfg)
		_, knownMaxTS := s.knownMaxTSTemplates[ec.templateKey]
		meta := &shadow.StmtExecMeta{
			WarningCount:         digest.WarningCount,
			HasCalcFoundRows:     ec.classify.HasCalcFoundRows,
			InExplicitTxn:        s.inExplicitTxn,
			IsReadCommitted:      s.isReadCommitted,
			CachedTxnTS:          s.cachedTxnTS,
			IsSingleTablePointEq: ec.classify.IsSingleTablePointEq && s.tidbSnapshot == "" && s.tidbReadStaleness == "",
			KnownMaxTSTemplate:   knownMaxTS,
			QueryLastQueryInfo: func(_ context.Context) (string, error) {
				return queryLastQueryInfoOnPrimary(mgr.cmdProcessor, backendIO)
			},
		}
		tsRes := provider.AfterPrimaryExec(ctx, meta, 0)
		if tsRes.SkipReason != "" {
			s.mgr.Stats().RecordSkip(ec.cmdLabel, tsRes.SkipReason)
			return
		}
		if meta.ObservedMaxTS && ec.classify.IsSingleTablePointEq && ec.templateKey != "" {
			if len(s.knownMaxTSTemplates) < maxKnownMaxTSTemplates {
				s.knownMaxTSTemplates[ec.templateKey] = struct{}{}
			}
		}
		if meta.ObservedPinnedTS > 0 && s.inExplicitTxn && !s.isReadCommitted && s.cachedTxnTS == 0 {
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
	s.cachedTxnTS = 0
	s.currentDB = ""
	s.sqlMode = pmysql.ModeNone
	s.tidbSnapshot = ""
	s.tidbReadStaleness = ""
	s.sessionPinned = false
	s.pinRecoverableAtTxn = false
	s.tryUnpinAtTxn = false
	s.sessionDirtyNeedsResync = false
}

func (s *shadowSession) observeUseStatement(sql string) {
	p := parser.New()
	p.SetSQLMode(s.sqlMode)
	stmts, _, err := p.ParseSQL(sql)
	if err != nil || len(stmts) != 1 {
		return
	}
	if u, ok := stmts[0].(*ast.UseStmt); ok {
		s.currentDB = u.DBName
	}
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
		if v.Value == nil {
			continue
		}
		valExpr, ok := v.Value.(ast.ValueExpr)
		if !ok {
			continue
		}
		rawVal := fmt.Sprint(valExpr.GetValue())
		switch name {
		case "transaction_isolation", "tx_isolation":
			norm := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(rawVal), "-", " "))
			if norm == "READ COMMITTED" {
				s.isReadCommitted = true
			} else if norm == "REPEATABLE READ" {
				s.isReadCommitted = false
			}
		case "sql_mode":
			if mode, err := pmysql.GetSQLMode(rawVal); err == nil {
				s.sqlMode = mode
			}
		case "tidb_snapshot":
			s.tidbSnapshot = strings.TrimSpace(rawVal)
		case "tidb_read_staleness":
			v := strings.TrimSpace(rawVal)
			if v == "0" {
				v = ""
			}
			s.tidbReadStaleness = v
		case "max_allowed_packet":
			if n, err := strconv.ParseUint(rawVal, 10, 64); err == nil && n > 0 {
				s.maxAllowedPacket = n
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
	statesJSON, token, err := mgr.querySessionStates(backendIO)
	if err != nil {
		var myErr *mysql.MyError
		if errors.As(err, &myErr) && myErr.Code == errCodeSessionStateFail {
			s.mgr.Stats().RecordResync(shadow.ResyncResultSkipped8146)
			return false
		}
		s.mgr.Stats().RecordResync(shadow.ResyncResultFailed)
		return false
	}
	if len(token) == 0 {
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
		sessionStates: statesJSON,
		sessionToken:  token,
		authSnap:      s.snapshotAuth(mgr),
	}
	if dropReason := s.enqueue(task); dropReason != "" {
		s.sessionDirtyNeedsResync = true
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
			s.handleTask(ctx, task)
			s.releaseTaskBytes(task.byteSize)
		}
	}
}

func (s *shadowSession) handleTask(ctx context.Context, task shadowTask) {
	cfg := s.mgr.Config()
	if !cfg.Enabled {
		s.closeShadowConn()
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
			s.mgr.Stats().RecordResync(shadow.ResyncResultSkippedBindings)
			return
		}
		s.logger.Debug("shadow SET SESSION_STATES failed", zap.Error(err))
		s.closeShadowConn()
		s.workerNeedsResync.Store(true)
		s.mgr.Stats().RecordResync(shadow.ResyncResultFailed)
		return
	}

	if sessionStatesHasAutocommitOff(task.sessionStates) {
		if err := s.sendSimpleCmd(cfg.ExecTimeout, pnet.MakeQueryPacket("SET SESSION autocommit = 1")); err != nil {
			s.logger.Debug("shadow restore autocommit=1 failed", zap.Error(err))
			s.closeShadowConn()
			s.workerNeedsResync.Store(true)
			s.mgr.Stats().RecordResync(shadow.ResyncResultFailed)
			return
		}
	}

	s.blockedBindings = false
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
	_ = conn.SetDeadline(time.Now().Add(dialTimeout))

	shadowIO := pnet.NewPacketIO(conn, s.logger.Named("shadow_io"), authSnap.connBufferSize, pnet.WithWrapError(ErrBackendConn))
	if err := s.handshakeShadow(shadowIO, authSnap, sessionToken, s.mgr.backendTLS()); err != nil {
		_ = shadowIO.Close()
		s.mgr.Pool().Release(be.BackendID)
		return err
	}
	_ = conn.SetDeadline(time.Time{})

	s.shadowConn = conn
	s.shadowIO = shadowIO
	s.shadowBackend = be
	s.hasShadowBE = true
	return nil
}

func (s *shadowSession) setShadowDeadline(timeout time.Duration) {
	if s.shadowConn == nil {
		return
	}
	if timeout > 0 {
		_ = s.shadowConn.SetDeadline(time.Now().Add(timeout))
	} else {
		_ = s.shadowConn.SetDeadline(time.Time{})
	}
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
	if pnet.IsErrorPacket(serverPkt[0]) {
		return pnet.ParseErrorPacket(serverPkt)
	}
	initHS := pnet.ParseInitialHandshake(serverPkt)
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
	switch pkt[0] {
	case pnet.OKHeader.Byte():
		if err := setCompress(shadowIO, resp.Capability, authSnap.zstdLevel); err != nil {
			return err
		}
		s.shadowCap = resp.Capability
		return nil
	case pnet.ErrHeader.Byte():
		return pnet.ParseErrorPacket(pkt)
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
	if s.blockedBindings || s.shadowIO == nil {
		s.workerNeedsResync.Store(true)
		return
	}

	switch task.cmd {
	case pnet.ComChangeUser:
		// Close and force fresh attach via SHOW SESSION_STATES under the new user.
		s.closeShadowConn()
		clear(s.psIDMapping)
		clear(s.psBlocked)
		s.workerNeedsResync.Store(true)
		return

	case pnet.ComResetConnection:
		clear(s.psIDMapping)
		clear(s.psBlocked)
		s.blockedBindings = false
		if err := s.sendSimpleCmd(cfg.ExecTimeout, task.request); err != nil {
			s.closeShadowConn()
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
			s.workerNeedsResync.Store(true)
			s.mgr.Stats().RecordDrop(shadow.DropReasonSyncFailed)
		}
		return

	default:
		if err := s.sendSimpleCmd(cfg.ExecTimeout, task.request); err != nil {
			if pnet.IsMySQLError(err) {
				// Non-fatal state sync mismatch (e.g. unsupported sysvar): trigger clean resync.
				s.workerNeedsResync.Store(true)
			} else {
				s.closeShadowConn()
				s.workerNeedsResync.Store(true)
			}
			s.mgr.Stats().RecordDrop(shadow.DropReasonSyncFailed)
			return
		}
		if task.forceAutocommitOn {
			if err := s.sendSimpleCmd(cfg.ExecTimeout, pnet.MakeQueryPacket("SET SESSION autocommit = 1")); err != nil {
				s.closeShadowConn()
				s.workerNeedsResync.Store(true)
				s.mgr.Stats().RecordDrop(shadow.DropReasonSyncFailed)
			}
		}
	}
}

func (s *shadowSession) execShadowPrepare(task shadowTask, timeout time.Duration) {
	if s.shadowIO == nil {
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
		s.workerNeedsResync.Store(true)
		s.mgr.Stats().RecordDrop(shadow.DropReasonSyncFailed)
		return
	}
	resp, err := s.shadowIO.ReadPacket()
	if err != nil {
		s.closeShadowConn()
		s.workerNeedsResync.Store(true)
		s.mgr.Stats().RecordDrop(shadow.DropReasonSyncFailed)
		return
	}
	switch resp[0] {
	case pnet.ErrHeader.Byte():
		myErr := pnet.ParseErrorPacket(resp)
		var mErr *mysql.MyError
		if errors.As(myErr, &mErr) && mErr.Code == errCodeNotSupportedYet {
			// Statement is not yet supported on tidb-rs; record per-stmt block without dirting session.
			s.psBlocked[task.primaryStmtID] = true
			return
		}
		s.workerNeedsResync.Store(true)
		s.mgr.Stats().RecordDrop(shadow.DropReasonSyncFailed)
	case pnet.OKHeader.Byte():
		if len(resp) < 9 {
			s.closeShadowConn()
			s.workerNeedsResync.Store(true)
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
				s.workerNeedsResync.Store(true)
				return
			}
		}
		s.psIDMapping[task.primaryStmtID] = shadowID
	default:
		s.closeShadowConn()
		s.workerNeedsResync.Store(true)
	}
}

func (s *shadowSession) execCompare(task shadowTask, cfg config.ShadowConfig) {
	if s.blockedBindings || s.shadowIO == nil {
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
			s.workerNeedsResync.Store(true)
			s.mgr.Stats().RecordDrop(shadow.DropReasonSyncFailed)
			return
		}
		rewritten, ok := shadow.RewriteStmtExecute(task.request, shadowID, task.numParams, task.cachedParamTypes)
		if !ok {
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
	switch resp[0] {
	case pnet.OKHeader.Byte(), pnet.EOFHeader.Byte():
		return nil
	case pnet.ErrHeader.Byte():
		return pnet.ParseErrorPacket(resp)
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
		if pnet.IsErrorPacket(pkt[0]) {
			return pnet.ParseErrorPacket(pkt)
		}
		if !deprecateEOF && pnet.IsEOFPacket(pkt[0], len(pkt)) {
			// Wait for second EOF if this was column-end EOF.
			for {
				pkt2, err := s.shadowIO.ReadPacket()
				if err != nil {
					return err
				}
				if pnet.IsErrorPacket(pkt2[0]) {
					return pnet.ParseErrorPacket(pkt2)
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
	if s.shadowIO != nil {
		_ = s.shadowIO.Close()
		s.shadowIO = nil
	}
	s.shadowConn = nil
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
	if parsed.CurrentDB != "" {
		s.currentDB = parsed.CurrentDB
	}
	if rawMode, ok := parsed.SysVars["sql_mode"]; ok {
		if mode, err := pmysql.GetSQLMode(rawMode); err == nil {
			s.sqlMode = mode
		}
	}
	if iso, ok := parsed.SysVars["transaction_isolation"]; ok {
		norm := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(iso), "-", " "))
		if norm == "READ COMMITTED" {
			s.isReadCommitted = true
		} else if norm == "REPEATABLE READ" {
			s.isReadCommitted = false
		}
	}
	if snap, ok := parsed.SysVars["tidb_snapshot"]; ok {
		s.tidbSnapshot = strings.TrimSpace(snap)
	}
	if stale, ok := parsed.SysVars["tidb_read_staleness"]; ok {
		v := strings.TrimSpace(stale)
		if v == "0" {
			v = ""
		}
		s.tidbReadStaleness = v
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
