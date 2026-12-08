// Copyright 2026 PingCAP, Inc.
// SPDX-License-Identifier: Apache-2.0

package backend

import (
	"context"
	"encoding/binary"
	"math"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-mysql-org/go-mysql/mysql"
	"github.com/pingcap/tidb/pkg/parser"
	"github.com/pingcap/tiproxy/lib/config"
	"github.com/pingcap/tiproxy/lib/util/logger"
	"github.com/pingcap/tiproxy/pkg/balance/observer"
	pnet "github.com/pingcap/tiproxy/pkg/proxy/net"
	"github.com/pingcap/tiproxy/pkg/proxy/shadow"
	"github.com/pingcap/tiproxy/pkg/testkit"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
)

type staticShadowPool struct {
	mu       sync.Mutex
	backends []observer.ShadowBackend
	active   map[string]int
}

func newStaticShadowPool(addr string) *staticShadowPool {
	return &staticShadowPool{
		backends: []observer.ShadowBackend{
			{
				BackendID:          addr,
				Addr:               addr,
				Local:              true,
				SupportRedirection: true,
			},
		},
		active: make(map[string]int),
	}
}

func (p *staticShadowPool) Acquire() (observer.ShadowBackend, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.backends) == 0 {
		return observer.ShadowBackend{}, false
	}
	b := p.backends[0]
	p.active[b.BackendID]++
	return b, true
}

func (p *staticShadowPool) Release(id string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.active[id] > 0 {
		p.active[id]--
	}
}

func (p *staticShadowPool) HealthyCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.backends)
}

func (p *staticShadowPool) Snapshot() []observer.ShadowBackend {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]observer.ShadowBackend, len(p.backends))
	copy(out, p.backends)
	return out
}

func (p *staticShadowPool) Close() {}

type testConfigGetter struct {
	mu  sync.RWMutex
	cfg *config.Config
}

func (g *testConfigGetter) GetConfig() *config.Config {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.cfg.Clone()
}

type recordedShadowCmd struct {
	cmd     byte
	payload []byte
}

// mockShadowServer speaks minimal MySQL handshake (accepting tidb_session_token)
// and records every command sent by TiProxy's shadowSession worker.
type mockShadowServer struct {
	t                 *testing.T
	listener          net.Listener
	addr              string
	nextStmtID        atomic.Uint32
	blockCh           chan struct{}
	blockActive       atomic.Bool
	closeOnQuery      atomic.Bool
	failBindings      atomic.Bool
	failNonStateSet   atomic.Bool
	sendEmptyOnShadow atomic.Bool
	sendShortErr      atomic.Bool
	inExecCh          chan struct{}

	mu         sync.Mutex
	authPlugin string
	authToken  string
	cmds       []recordedShadowCmd
	conns      []net.Conn
}

func newMockShadowServer(t *testing.T, initialStmtID uint32) *mockShadowServer {
	ln, addr := testkit.StartListener(t, "127.0.0.1:0")
	s := &mockShadowServer{
		t:        t,
		listener: ln,
		addr:     addr,
		blockCh:  make(chan struct{}),
	}
	s.nextStmtID.Store(initialStmtID)
	go s.serve()
	t.Cleanup(s.close)
	return s
}

func (s *mockShadowServer) pause() {
	s.mu.Lock()
	s.blockCh = make(chan struct{})
	s.mu.Unlock()
	s.blockActive.Store(true)
}

func (s *mockShadowServer) resume() {
	s.blockActive.Store(false)
	s.mu.Lock()
	ch := s.blockCh
	s.mu.Unlock()
	select {
	case <-ch:
	default:
		close(ch)
	}
}

func (s *mockShadowServer) close() {
	s.resume()
	_ = s.listener.Close()
	s.mu.Lock()
	for _, c := range s.conns {
		_ = c.Close()
	}
	s.mu.Unlock()
}

func (s *mockShadowServer) recorded() []recordedShadowCmd {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]recordedShadowCmd, len(s.cmds))
	copy(out, s.cmds)
	return out
}

func (s *mockShadowServer) serve() {
	lg, _ := logger.CreateLoggerForTest(s.t)
	for {
		conn, err := s.listener.Accept()
		if err != nil {
			return
		}
		s.mu.Lock()
		s.conns = append(s.conns, conn)
		s.mu.Unlock()
		go s.handleConn(conn, lg)
	}
}

func (s *mockShadowServer) handleConn(conn net.Conn, lg *zap.Logger) {
	defer func() { _ = conn.Close() }()
	pktIO := pnet.NewPacketIO(conn, lg, 0)
	var salt [20]byte
	capFlags := pnet.ClientProtocol41 | pnet.ClientSecureConnection | pnet.ClientPluginAuth | pnet.ClientDeprecateEOF | pnet.ClientConnectWithDB
	if err := pktIO.WritePacket(pnet.MakeInitialHandshake(capFlags, salt, pnet.AuthTiDBSessionToken, "8.5.8-tidb-rs", 1), true); err != nil {
		return
	}
	clientPkt, err := pktIO.ReadPacket()
	if err != nil {
		return
	}
	resp, err := pnet.ParseHandshakeResponse(clientPkt)
	if err != nil {
		return
	}
	s.mu.Lock()
	s.authPlugin = resp.AuthPlugin
	s.authToken = string(resp.AuthData)
	s.mu.Unlock()

	okPkt := []byte{pnet.OKHeader.Byte(), 0, 0, 0x02, 0x00, 0, 0}
	if err := pktIO.WritePacket(okPkt, true); err != nil {
		return
	}

	for {
		pktIO.ResetSequence()
		req, err := pktIO.ReadPacket()
		if err != nil || len(req) == 0 {
			return
		}
		if s.blockActive.Load() {
			if s.inExecCh != nil {
				select {
				case s.inExecCh <- struct{}{}:
				default:
				}
			}
			s.mu.Lock()
			ch := s.blockCh
			s.mu.Unlock()
			<-ch
		}
		if s.closeOnQuery.Load() && req[0] == shadow.ComShadowExec {
			return
		}
		cp := append([]byte(nil), req...)
		s.mu.Lock()
		s.cmds = append(s.cmds, recordedShadowCmd{cmd: req[0], payload: cp})
		s.mu.Unlock()

		if s.sendEmptyOnShadow.Load() && req[0] == shadow.ComShadowExec {
			if err := pktIO.WritePacket([]byte{}, true); err != nil {
				return
			}
			continue
		}
		if s.sendShortErr.Load() && req[0] == shadow.ComShadowExec {
			if err := pktIO.WritePacket([]byte{pnet.ErrHeader.Byte()}, true); err != nil {
				return
			}
			continue
		}
		if req[0] == pnet.ComQuery.Byte() {
			sql := pnet.ParseQueryPacket(req[1:])
			if s.failBindings.Load() && strings.Contains(sql, "SET SESSION_STATES") {
				errPkt := pnet.MakeErrPacket(mysql.NewDefaultError(errCodeNotSupportedYet, "bindings not supported"))
				if err := pktIO.WritePacket(errPkt, true); err != nil {
					return
				}
				continue
			}
			if s.failNonStateSet.Load() && !strings.Contains(sql, "SET SESSION_STATES") && strings.HasPrefix(strings.ToUpper(strings.TrimSpace(sql)), "SET ") {
				errPkt := pnet.MakeErrPacket(mysql.NewDefaultError(1193, "unknown system variable"))
				if err := pktIO.WritePacket(errPkt, true); err != nil {
					return
				}
				continue
			}
		}

		switch req[0] {
		case pnet.ComStmtPrepare.Byte():
			stmtID := s.nextStmtID.Add(1) - 1
			// OK: 0x00 + stmtID(4B) + numCols(2B=0) + numParams(2B=1) + filler(1B) + warnings(2B)
			prepOK := make([]byte, 12)
			prepOK[0] = pnet.OKHeader.Byte()
			binary.LittleEndian.PutUint32(prepOK[1:5], stmtID)
			binary.LittleEndian.PutUint16(prepOK[5:7], 0)
			binary.LittleEndian.PutUint16(prepOK[7:9], 1)
			if err := pktIO.WritePacket(prepOK, false); err != nil {
				return
			}
			// 1 parameter ColumnDefinition41 packet
			if err := pktIO.WritePacket([]byte("param-def"), true); err != nil {
				return
			}
		case pnet.ComStmtClose.Byte():
			// No reply for COM_STMT_CLOSE.
		default:
			if err := pktIO.WritePacket(okPkt, true); err != nil {
				return
			}
		}
	}
}

func makePrimaryOK(status, warnings uint16) []byte {
	b := []byte{pnet.OKHeader.Byte(), 0, 0, 0, 0, 0, 0}
	binary.LittleEndian.PutUint16(b[3:5], status)
	binary.LittleEndian.PutUint16(b[5:7], warnings)
	return b
}

func makePrimaryResultSetPackets(colName, rowVal string, warnings uint16) [][]byte {
	col := []byte("col-" + colName)
	row := append([]byte{byte(len(rowVal))}, []byte(rowVal)...)
	okEOF := []byte{pnet.EOFHeader.Byte(), 0, 0, 0x02, 0x00, 0, 0}
	binary.LittleEndian.PutUint16(okEOF[5:7], warnings)
	return [][]byte{
		{1},
		col,
		row,
		okEOF,
	}
}

func TestShadowSessionEndToEndAndDropResilience(t *testing.T) {
	lg, _ := logger.CreateLoggerForTest(t)
	shadowSrv := newMockShadowServer(t, 77)

	cfg := config.NewConfig()
	cfg.Shadow.Enabled = true
	cfg.Shadow.TsMode = config.ShadowTsModeLastQueryInfo
	cfg.Shadow.SafeLastStmtState = true
	cfg.Shadow.SkipPkUkPointGet = true
	cfg.Shadow.MaxConnQueueLen = 2 // small queue to exercise drop-not-block backpressure
	cfg.Shadow.ExecTimeout = 2 * time.Second
	cfg.Shadow.TokenVerifyTimeout = 2 * time.Second

	cfgGetter := &testConfigGetter{cfg: cfg}
	pool := newStaticShadowPool(shadowSrv.addr)
	shadowMgr := NewShadowManager(lg.Named("shadow_mgr"), pool, cfgGetter, nil, nil)

	// Wire primary mock PacketIO pair via net.Pipe.
	primaryProxyConn, primaryServerConn := net.Pipe()
	clientProxyConn, clientAppConn := net.Pipe()
	t.Cleanup(func() {
		_ = primaryProxyConn.Close()
		_ = primaryServerConn.Close()
		_ = clientProxyConn.Close()
		_ = clientAppConn.Close()
	})

	primaryIO := pnet.NewPacketIO(primaryProxyConn, lg.Named("primary_io"), 0)
	clientIO := pnet.NewPacketIO(clientProxyConn, lg.Named("client_io"), 0)
	primarySrvIO := pnet.NewPacketIO(primaryServerConn, lg.Named("primary_srv"), 0)
	clientAppIO := pnet.NewPacketIO(clientAppConn, lg.Named("client_app"), 0)

	var lastQueryInfoHits atomic.Int32
	var primaryWarnings atomic.Uint32
	// Primary mock server loop (emulates stock Go TiDB v8.5.8).
	go func() {
		for {
			primarySrvIO.ResetSequence()
			req, err := primarySrvIO.ReadPacket()
			if err != nil || len(req) == 0 {
				return
			}
			switch req[0] {
			case pnet.ComQuery.Byte():
				sql := pnet.ParseQueryPacket(req[1:])
				switch {
				case sql == sqlQueryState:
					// Return 2-column ResultSet: Session_states, Session_token
					statesJSON := `{"current-db":"test"}`
					token := "test-session-token-123"
					col1 := pnet.DumpLengthEncodedString(nil, []byte("def"))
					col1 = pnet.DumpLengthEncodedString(col1, nil)
					col1 = pnet.DumpLengthEncodedString(col1, nil)
					col1 = pnet.DumpLengthEncodedString(col1, nil)
					col1 = pnet.DumpLengthEncodedString(col1, []byte(sessionStatesCol))
					col1 = pnet.DumpLengthEncodedString(col1, []byte(sessionStatesCol))
					col1 = append(col1, 0x0c, 33, 0, 0, 0, 0, 0, 0xfd, 0, 0, 0, 0, 0)

					col2 := pnet.DumpLengthEncodedString(nil, []byte("def"))
					col2 = pnet.DumpLengthEncodedString(col2, nil)
					col2 = pnet.DumpLengthEncodedString(col2, nil)
					col2 = pnet.DumpLengthEncodedString(col2, nil)
					col2 = pnet.DumpLengthEncodedString(col2, []byte(sessionTokenCol))
					col2 = pnet.DumpLengthEncodedString(col2, []byte(sessionTokenCol))
					col2 = append(col2, 0x0c, 33, 0, 0, 0, 0, 0, 0xfd, 0, 0, 0, 0, 0)

					var row []byte
					row = pnet.DumpLengthEncodedString(row, []byte(statesJSON))
					row = pnet.DumpLengthEncodedString(row, []byte(token))

					okEOF := []byte{pnet.EOFHeader.Byte(), 0, 0, 0x02, 0x00, 0, 0}
					_ = primarySrvIO.WritePacket([]byte{2}, false)
					_ = primarySrvIO.WritePacket(col1, false)
					_ = primarySrvIO.WritePacket(col2, false)
					_ = primarySrvIO.WritePacket(row, false)
					_ = primarySrvIO.WritePacket(okEOF, true)

				case sql == shadow.SQLSelectLastQueryInfo:
					lastQueryInfoHits.Add(1)
					infoJSON := `{"txn_scope":"global","start_ts":450000000000000555,"for_update_ts":450000000000000555}`
					col := pnet.DumpLengthEncodedString(nil, []byte("def"))
					col = pnet.DumpLengthEncodedString(col, nil)
					col = pnet.DumpLengthEncodedString(col, nil)
					col = pnet.DumpLengthEncodedString(col, nil)
					col = pnet.DumpLengthEncodedString(col, []byte("@@tidb_last_query_info"))
					col = pnet.DumpLengthEncodedString(col, nil)
					col = append(col, 0x0c, 33, 0, 0, 0, 0, 0, 0xfd, 0, 0, 0, 0, 0)
					row := pnet.DumpLengthEncodedString(nil, []byte(infoJSON))
					okEOF := []byte{pnet.EOFHeader.Byte(), 0, 0, 0x02, 0x00, 0, 0}
					_ = primarySrvIO.WritePacket([]byte{1}, false)
					_ = primarySrvIO.WritePacket(col, false)
					_ = primarySrvIO.WritePacket(row, false)
					_ = primarySrvIO.WritePacket(okEOF, true)

				case strings.HasPrefix(sql, "SELECT"):
					pkts := makePrimaryResultSetPackets("a", "hello", uint16(primaryWarnings.Load()))
					for i, pkt := range pkts {
						_ = primarySrvIO.WritePacket(pkt, i == len(pkts)-1)
					}

				default:
					_ = primarySrvIO.WritePacket(makePrimaryOK(0x0002, 0), true)
				}

			case pnet.ComStmtPrepare.Byte():
				prepOK := make([]byte, 12)
				prepOK[0] = pnet.OKHeader.Byte()
				binary.LittleEndian.PutUint32(prepOK[1:5], 1) // primary stmtID = 1
				binary.LittleEndian.PutUint16(prepOK[5:7], 0)
				binary.LittleEndian.PutUint16(prepOK[7:9], 1) // 1 param
				_ = primarySrvIO.WritePacket(prepOK, false)
				_ = primarySrvIO.WritePacket([]byte("param-def"), true)

			case pnet.ComStmtExecute.Byte():
				pkts := makePrimaryResultSetPackets("val", "row1", 0)
				for i, pkt := range pkts {
					_ = primarySrvIO.WritePacket(pkt, i == len(pkts)-1)
				}
			}
		}
	}()

	bcCfg := &BCConfig{ShadowMgr: shadowMgr}
	bcCfg.check()
	mgr := NewBackendConnManager(lg.Named("mgr"), nil, nil, 1001, bcCfg, nil)
	mgr.authenticator.user = "root"
	mgr.authenticator.dbname = "test"
	mgr.authenticator.capability = pnet.ClientProtocol41 | pnet.ClientSecureConnection | pnet.ClientPluginAuth | pnet.ClientDeprecateEOF | pnet.ClientConnectWithDB
	mgr.cmdProcessor.capability = mgr.authenticator.capability
	mgr.clientIO = clientIO
	mgr.publishBackend(primaryIO, nil)
	mgr.shadowSess = newShadowSession(context.Background(), shadowMgr, lg.Named("shadow_sess"), 1001)
	t.Cleanup(func() {
		mgr.shadowSess.Close()
	})

	runPrimaryCmd := func(req []byte, expectPackets int) {
		t.Helper()
		clientIO.ResetSequence()
		clientAppIO.ResetSequence()
		done := make(chan error, 1)
		go func() {
			for range expectPackets {
				if _, err := clientAppIO.ReadPacket(); err != nil {
					done <- err
					return
				}
			}
			done <- nil
		}()

		cmd := pnet.Command(req[0])
		var prepID uint32
		var prepParams uint16
		if cmd == pnet.ComStmtPrepare {
			mgr.cmdProcessor.prepareEndHook = func(id uint32, numParams uint16) {
				prepID = id
				prepParams = numParams
			}
		}
		ec := mgr.shadowSess.prepareCommand(cmd, req, false, mgr.cmdProcessor, primaryIO)
		_, err := mgr.cmdProcessor.executeCmd(req, clientIO, primaryIO, false, false)
		require.NoError(t, err)
		require.NoError(t, <-done)
		mgr.shadowSess.finishCommand(context.Background(), ec, err, prepID, prepParams, mgr, primaryIO)
		mgr.cmdProcessor.prepareEndHook = nil
	}

	// 1. Plain SELECT -> lazy attach (SHOW SESSION_STATES -> token auth -> SET SESSION_STATES) + COM_SHADOW_EXEC!
	runPrimaryCmd(pnet.MakeQueryPacket("SELECT a FROM t WHERE k = 1"), 4)
	require.Eventually(t, func() bool {
		cmds := shadowSrv.recorded()
		return len(cmds) >= 2 && cmds[len(cmds)-1].cmd == shadow.ComShadowExec
	}, 2*time.Second, 10*time.Millisecond)

	shadowSrv.mu.Lock()
	require.Equal(t, pnet.AuthTiDBSessionToken, shadowSrv.authPlugin)
	require.Equal(t, "test-session-token-123", shadowSrv.authToken)
	shadowSrv.mu.Unlock()

	cmds := shadowSrv.recorded()
	require.Equal(t, pnet.ComQuery.Byte(), cmds[0].cmd)
	require.Contains(t, string(cmds[0].payload[1:]), "SET SESSION_STATES")
	lastExec := cmds[len(cmds)-1].payload
	require.Equal(t, shadow.ComShadowExec, lastExec[0])
	hdr := lastExec[1 : 1+shadow.ShadowEnvelopeHeaderLen]
	require.Equal(t, shadow.ShadowEnvelopeVersion, hdr[0])
	require.Equal(t, shadow.FlagTsPinned, hdr[1])
	require.Equal(t, uint64(450000000000000555), binary.LittleEndian.Uint64(hdr[2:10]))
	require.Equal(t, shadow.ResultKindResultSet, hdr[10])
	require.Equal(t, uint64(1), binary.LittleEndian.Uint64(hdr[107:115])) // row_count == 1
	require.Equal(t, pnet.ComQuery.Byte(), hdr[164])
	require.Equal(t, "SELECT a FROM t WHERE k = 1", string(lastExec[1+shadow.ShadowEnvelopeHeaderLen:]))

	// 2. Query with warning_count > 0 -> skips @@tidb_last_query_info (SHOW WARNINGS preserved!).
	hitsBefore := lastQueryInfoHits.Load()
	primaryWarnings.Store(2)
	runPrimaryCmd(pnet.MakeQueryPacket("SELECT a FROM t WHERE k = 2"), 4)
	primaryWarnings.Store(0)
	require.Equal(t, hitsBefore, lastQueryInfoHits.Load())
	require.Equal(t, uint64(1), shadowMgr.Stats().Snapshot().SkippedPreserveWarning)

	// 3. COM_STMT_PREPARE (primary ID=1, shadow ID=77) + M2 param_types drop resilience!
	prepReq := append([]byte{pnet.ComStmtPrepare.Byte()}, []byte("SELECT val FROM t WHERE k = ?")...)
	runPrimaryCmd(prepReq, 2)
	require.Eventually(t, func() bool {
		for _, c := range shadowSrv.recorded() {
			if c.cmd == pnet.ComStmtPrepare.Byte() {
				return true
			}
		}
		return false
	}, 2*time.Second, 10*time.Millisecond)

	// Pause shadow backend, fill queue with 3 dummy SELECTs so queue_full drops the flag=1 execute!
	shadowSrv.pause()
	paramTypes := []byte{0x03, 0x00} // MYSQL_TYPE_LONG
	paramVal := []byte{42, 0, 0, 0}
	execFlag1 := make([]byte, 10)
	execFlag1[0] = pnet.ComStmtExecute.Byte()
	binary.LittleEndian.PutUint32(execFlag1[1:5], 1)
	binary.LittleEndian.PutUint32(execFlag1[6:10], 1)
	execFlag1 = append(execFlag1, 0x00, 0x01) // nullBitmap=0x00, new_params_bound_flag=1
	execFlag1 = append(execFlag1, paramTypes...)
	execFlag1 = append(execFlag1, paramVal...)

	// Flood queue (len 2 + 1 in-flight on worker = 3) so the 4th (execFlag1) is guaranteed dropped!
	for range 4 {
		runPrimaryCmd(pnet.MakeQueryPacket("SELECT a FROM t WHERE k = 9"), 4)
	}
	runPrimaryCmd(execFlag1, 4) // Dropped by queue_full, YET lastBoundParamTypes MUST be cached!
	require.GreaterOrEqual(t, shadowMgr.Stats().Snapshot().DroppedBackpressure, uint64(1))

	// Resume shadow, wait for backlog to drain, then send flag=0 execute!
	shadowSrv.resume()
	require.Eventually(t, func() bool {
		return len(mgr.shadowSess.taskCh) == 0 && mgr.shadowSess.connQueueBytes.Load() == 0
	}, 2*time.Second, 10*time.Millisecond)

	execFlag0 := make([]byte, 10)
	execFlag0[0] = pnet.ComStmtExecute.Byte()
	binary.LittleEndian.PutUint32(execFlag0[1:5], 1)
	binary.LittleEndian.PutUint32(execFlag0[6:10], 1)
	execFlag0 = append(execFlag0, 0x00, 0x00) // nullBitmap=0x00, new_params_bound_flag=0 (NO types on wire!)
	execFlag0 = append(execFlag0, paramVal...)

	cmdsBeforeExec0 := len(shadowSrv.recorded())
	runPrimaryCmd(execFlag0, 4)
	require.Eventually(t, func() bool {
		return len(shadowSrv.recorded()) > cmdsBeforeExec0
	}, 2*time.Second, 10*time.Millisecond)

	// Verify shadow received COM_SHADOW_EXEC wrapping COM_STMT_EXECUTE with shadowStmtID=77 AND flag=1 + cached paramTypes!
	cmds = shadowSrv.recorded()
	execShadowPkt := cmds[len(cmds)-1].payload
	require.Equal(t, shadow.ComShadowExec, execShadowPkt[0])
	innerFrame := execShadowPkt[1+shadow.ShadowEnvelopeHeaderLen-1:] // starts at inner_cmd [164]
	require.Equal(t, pnet.ComStmtExecute.Byte(), innerFrame[0])
	require.Equal(t, uint32(77), binary.LittleEndian.Uint32(innerFrame[1:5]))
	require.Equal(t, byte(1), innerFrame[11]) // rewritten to new_params_bound_flag=1!
	require.Equal(t, paramTypes, innerFrame[12:14])
	require.Equal(t, paramVal, innerFrame[14:])

	// 4. User-var assignment pins session at finishedTxn and immediately enqueues in-place
	// COM_RESET_CONNECTION (0x1f) -> SET SESSION_STATES resync, so the next SELECT compares cleanly.
	cmdsBeforeResync := len(shadowSrv.recorded())
	runPrimaryCmd(pnet.MakeQueryPacket("SELECT @v := 1"), 4)
	require.Equal(t, uint64(1), shadowMgr.Stats().Snapshot().Pinned)

	runPrimaryCmd(pnet.MakeQueryPacket("SELECT a FROM t WHERE k = 100"), 4)
	require.Eventually(t, func() bool {
		return len(shadowSrv.recorded()) >= cmdsBeforeResync+3
	}, 2*time.Second, 10*time.Millisecond)

	cmds = shadowSrv.recorded()[cmdsBeforeResync:]
	require.Equal(t, pnet.ComResetConnection.Byte(), cmds[0].cmd)
	require.Equal(t, pnet.ComQuery.Byte(), cmds[1].cmd)
	require.Contains(t, string(cmds[1].payload[1:]), "SET SESSION_STATES")
	require.Equal(t, shadow.ComShadowExec, cmds[2].cmd)

	// 4b. BEGIN / COMMIT / SET autocommit=0 are tracked locally and NOT forwarded to shadow
	// (tidb-rs executes COM_SHADOW_EXEC at the primary's pinned read_ts outside local explicit txns).
	cmdsBeforeTxn := len(shadowSrv.recorded())
	runPrimaryCmd(pnet.MakeQueryPacket("BEGIN"), 1)
	runPrimaryCmd(pnet.MakeQueryPacket("SET autocommit = 0"), 1)
	runPrimaryCmd(pnet.MakeQueryPacket("SELECT a FROM t WHERE k = 101"), 4)
	runPrimaryCmd(pnet.MakeQueryPacket("COMMIT"), 1)
	runPrimaryCmd(pnet.MakeQueryPacket("SET autocommit = 1"), 1)
	require.Eventually(t, func() bool {
		return len(shadowSrv.recorded()) > cmdsBeforeTxn
	}, 2*time.Second, 10*time.Millisecond)
	// Give worker a brief window to ensure no extra BEGIN/COMMIT/SET autocommit packets arrived.
	time.Sleep(50 * time.Millisecond)
	txnCmds := shadowSrv.recorded()[cmdsBeforeTxn:]
	require.Len(t, txnCmds, 1)
	require.Equal(t, shadow.ComShadowExec, txnCmds[0].cmd)

	// 5. Shadow crash isolation: kill shadow server mid-flight -> primary still succeeds with 0 error!
	shadowSrv.closeOnQuery.Store(true)
	runPrimaryCmd(pnet.MakeQueryPacket("SELECT a FROM t WHERE k = 200"), 4)
	require.Eventually(t, func() bool {
		return shadowMgr.Stats().Snapshot().DroppedOther >= 1
	}, 2*time.Second, 10*time.Millisecond)
}

func TestSessionStatesHasAutocommitOff(t *testing.T) {
	require.True(t, sessionStatesHasAutocommitOff(`{"sys-vars":{"autocommit":"0"}}`))
	require.True(t, sessionStatesHasAutocommitOff(`{"sys-vars":{"autocommit":"OFF"}}`))
	require.False(t, sessionStatesHasAutocommitOff(`{"sys-vars":{"autocommit":"1"}}`))
	require.False(t, sessionStatesHasAutocommitOff(`{"sys-vars":{"autocommit":"ON"}}`))
	require.False(t, sessionStatesHasAutocommitOff(`{"current-db":"test"}`))
}

func TestShadowSessionMetadataTracking(t *testing.T) {
	s := &shadowSession{}
	s.applyPrimarySessionStatesMeta(`{"current-db":"information_schema","sys-vars":{"sql_mode":"NO_BACKSLASH_ESCAPES","transaction_isolation":"READ-COMMITTED","tidb_snapshot":"2026-01-01 00:00:00","tidb_read_staleness":"-5"}}`)
	require.Equal(t, "information_schema", s.currentDB)
	require.True(t, s.sqlMode.HasNoBackslashEscapesMode())
	require.True(t, s.isReadCommitted)
	require.Equal(t, "2026-01-01 00:00:00", s.tidbSnapshot)
	require.Equal(t, "-5", s.tidbReadStaleness)

	s.observeUseStatement("USE appdb")
	require.Equal(t, "appdb", s.currentDB)

	skip, force := s.observeSetStatement("SET tidb_snapshot = '', tidb_read_staleness = 0")
	require.False(t, skip)
	require.False(t, force)
	require.Empty(t, s.tidbSnapshot)
	require.Empty(t, s.tidbReadStaleness)
}

func TestShadowSessionSetIsolationAndStalenessTracking(t *testing.T) {
	s := &shadowSession{knownMaxTSTemplates: make(map[string]uint32)}

	// One-shot transaction isolation level.
	s.observeSetStatement("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
	require.True(t, s.oneShotReadCommitted)
	require.False(t, s.isReadCommitted)
	require.False(t, s.isolationUnknown)

	// Session transaction isolation level.
	s.observeSetStatement("SET SESSION TRANSACTION ISOLATION LEVEL READ COMMITTED")
	require.True(t, s.isReadCommitted)
	require.False(t, s.isolationUnknown)

	// Negative literal for tidb_read_staleness parses UnaryOperationExpr (-5).
	s.observeSetStatement("SET @@tidb_read_staleness = -5")
	require.Equal(t, "-5", s.tidbReadStaleness)
	require.False(t, s.stalenessUnknown)

	s.observeSetStatement("SET @@tidb_read_staleness = 0")
	require.Empty(t, s.tidbReadStaleness)
	require.False(t, s.stalenessUnknown)

	// Non-literal expressions fall back safely to unknown (forces slow path).
	s.observeSetStatement("SET tidb_snapshot = @ts")
	require.True(t, s.snapshotUnknown)

	s.observeSetStatement("SET @@transaction_isolation = @iso")
	require.True(t, s.isolationUnknown)

	s.observeSetStatement("SET @@tidb_read_staleness = @stale")
	require.True(t, s.stalenessUnknown)

	// Resync metadata clears unknown flags with authoritative session state values.
	s.applyPrimarySessionStatesMeta(`{"current-db":"db2","sys-vars":{"transaction_isolation":"REPEATABLE-READ","tidb_snapshot":"","tidb_read_staleness":"0"}}`)
	require.Equal(t, "db2", s.currentDB)
	require.False(t, s.isReadCommitted)
	require.False(t, s.isolationUnknown)
	require.False(t, s.snapshotUnknown)
	require.False(t, s.stalenessUnknown)
	require.Empty(t, s.tidbSnapshot)
	require.Empty(t, s.tidbReadStaleness)

	// User variables with matching names must NOT alter system-variable tracking.
	s.observeSetStatement("SET SESSION transaction_isolation = 'READ-COMMITTED'")
	require.True(t, s.isReadCommitted)
	s.observeSetStatement("SET @transaction_isolation = 'REPEATABLE-READ'")
	require.True(t, s.isReadCommitted)

	// SET tidb_snapshot = DEFAULT and '0' clear active/unknown snapshot state.
	s.observeSetStatement("SET tidb_snapshot = @ts")
	require.True(t, s.snapshotUnknown)
	s.observeSetStatement("SET tidb_snapshot = DEFAULT")
	require.False(t, s.snapshotUnknown)
	require.Empty(t, s.tidbSnapshot)
	s.observeSetStatement("SET tidb_snapshot = '0'")
	require.Empty(t, s.tidbSnapshot)

	// SET tidb_read_staleness = DEFAULT clears staleness.
	s.observeSetStatement("SET @@tidb_read_staleness = @stale")
	require.True(t, s.stalenessUnknown)
	s.observeSetStatement("SET @@tidb_read_staleness = DEFAULT")
	require.False(t, s.stalenessUnknown)
	require.Empty(t, s.tidbReadStaleness)

	// SET TRANSACTION READ ONLY AS OF TIMESTAMP tracks tx_read_ts.
	s.observeSetStatement("SET TRANSACTION READ ONLY AS OF TIMESTAMP '2026-01-01 00:00:00'")
	require.True(t, s.txReadTSActive)

	// Session reset assumes unknown isolation (global default may be RC).
	s.resetPrimaryTracking()
	require.True(t, s.isolationUnknown)
	require.False(t, s.txReadTSActive)
}

type shadowTestHarness struct {
	t                 *testing.T
	shadowSrv         *mockShadowServer
	cfgGetter         *testConfigGetter
	shadowMgr         *ShadowManager
	mgr               *BackendConnManager
	primaryIO         pnet.PacketIO
	clientIO          pnet.PacketIO
	clientAppIO       pnet.PacketIO
	showStateHits     atomic.Int32
	lastQueryInfoHits atomic.Int32
	primaryStateJSON  atomic.Value // string
	primaryErr8146    atomic.Bool
	primaryErrGeneric atomic.Bool
	primaryQueryErr   atomic.Bool
}

func newShadowTestHarness(t *testing.T, customizeCfg func(*config.Config)) *shadowTestHarness {
	t.Helper()
	lg, _ := logger.CreateLoggerForTest(t)
	shadowSrv := newMockShadowServer(t, 77)

	cfg := config.NewConfig()
	cfg.Shadow.Enabled = true
	cfg.Shadow.TsMode = config.ShadowTsModeLastQueryInfo
	cfg.Shadow.SafeLastStmtState = true
	cfg.Shadow.SkipPkUkPointGet = true
	cfg.Shadow.MaxConnQueueLen = 16
	cfg.Shadow.ExecTimeout = 2 * time.Second
	cfg.Shadow.TokenVerifyTimeout = 2 * time.Second
	if customizeCfg != nil {
		customizeCfg(cfg)
	}

	cfgGetter := &testConfigGetter{cfg: cfg}
	pool := newStaticShadowPool(shadowSrv.addr)
	shadowMgr := NewShadowManager(lg.Named("shadow_mgr"), pool, cfgGetter, nil, nil)

	primaryProxyConn, primaryServerConn := net.Pipe()
	clientProxyConn, clientAppConn := net.Pipe()
	t.Cleanup(func() {
		_ = primaryProxyConn.Close()
		_ = primaryServerConn.Close()
		_ = clientProxyConn.Close()
		_ = clientAppConn.Close()
	})

	primaryIO := pnet.NewPacketIO(primaryProxyConn, lg.Named("primary_io"), 0)
	clientIO := pnet.NewPacketIO(clientProxyConn, lg.Named("client_io"), 0)
	primarySrvIO := pnet.NewPacketIO(primaryServerConn, lg.Named("primary_srv"), 0)
	clientAppIO := pnet.NewPacketIO(clientAppConn, lg.Named("client_app"), 0)

	h := &shadowTestHarness{
		t:           t,
		shadowSrv:   shadowSrv,
		cfgGetter:   cfgGetter,
		shadowMgr:   shadowMgr,
		primaryIO:   primaryIO,
		clientIO:    clientIO,
		clientAppIO: clientAppIO,
	}
	h.primaryStateJSON.Store(`{"current-db":"test"}`)

	go func() {
		for {
			primarySrvIO.ResetSequence()
			req, err := primarySrvIO.ReadPacket()
			if err != nil || len(req) == 0 {
				return
			}
			switch req[0] {
			case pnet.ComQuery.Byte():
				sql := pnet.ParseQueryPacket(req[1:])
				switch {
				case sql == sqlQueryState:
					h.showStateHits.Add(1)
					if h.primaryErr8146.Load() {
						_ = primarySrvIO.WritePacket(pnet.MakeErrPacket(mysql.NewDefaultError(errCodeSessionStateFail, "temporary table exists")), true)
						continue
					}
					if h.primaryErrGeneric.Load() {
						_ = primarySrvIO.WritePacket(pnet.MakeErrPacket(mysql.NewDefaultError(1105, "internal error")), true)
						continue
					}
					statesJSON := h.primaryStateJSON.Load().(string)
					token := "test-session-token-123"
					col1 := pnet.DumpLengthEncodedString(nil, []byte("def"))
					col1 = pnet.DumpLengthEncodedString(col1, nil)
					col1 = pnet.DumpLengthEncodedString(col1, nil)
					col1 = pnet.DumpLengthEncodedString(col1, nil)
					col1 = pnet.DumpLengthEncodedString(col1, []byte(sessionStatesCol))
					col1 = pnet.DumpLengthEncodedString(col1, []byte(sessionStatesCol))
					col1 = append(col1, 0x0c, 33, 0, 0, 0, 0, 0, 0xfd, 0, 0, 0, 0, 0)

					col2 := pnet.DumpLengthEncodedString(nil, []byte("def"))
					col2 = pnet.DumpLengthEncodedString(col2, nil)
					col2 = pnet.DumpLengthEncodedString(col2, nil)
					col2 = pnet.DumpLengthEncodedString(col2, nil)
					col2 = pnet.DumpLengthEncodedString(col2, []byte(sessionTokenCol))
					col2 = pnet.DumpLengthEncodedString(col2, []byte(sessionTokenCol))
					col2 = append(col2, 0x0c, 33, 0, 0, 0, 0, 0, 0xfd, 0, 0, 0, 0, 0)

					var row []byte
					row = pnet.DumpLengthEncodedString(row, []byte(statesJSON))
					row = pnet.DumpLengthEncodedString(row, []byte(token))

					okEOF := []byte{pnet.EOFHeader.Byte(), 0, 0, 0x02, 0x00, 0, 0}
					_ = primarySrvIO.WritePacket([]byte{2}, false)
					_ = primarySrvIO.WritePacket(col1, false)
					_ = primarySrvIO.WritePacket(col2, false)
					_ = primarySrvIO.WritePacket(row, false)
					_ = primarySrvIO.WritePacket(okEOF, true)

				case sql == shadow.SQLSelectLastQueryInfo:
					h.lastQueryInfoHits.Add(1)
					infoJSON := `{"txn_scope":"global","start_ts":450000000000000555,"for_update_ts":450000000000000555}`
					col := pnet.DumpLengthEncodedString(nil, []byte("def"))
					col = pnet.DumpLengthEncodedString(col, nil)
					col = pnet.DumpLengthEncodedString(col, nil)
					col = pnet.DumpLengthEncodedString(col, nil)
					col = pnet.DumpLengthEncodedString(col, []byte("@@tidb_last_query_info"))
					col = pnet.DumpLengthEncodedString(col, nil)
					col = append(col, 0x0c, 33, 0, 0, 0, 0, 0, 0xfd, 0, 0, 0, 0, 0)
					row := pnet.DumpLengthEncodedString(nil, []byte(infoJSON))
					okEOF := []byte{pnet.EOFHeader.Byte(), 0, 0, 0x02, 0x00, 0, 0}
					_ = primarySrvIO.WritePacket([]byte{1}, false)
					_ = primarySrvIO.WritePacket(col, false)
					_ = primarySrvIO.WritePacket(row, false)
					_ = primarySrvIO.WritePacket(okEOF, true)

				case strings.HasPrefix(sql, "SELECT") || strings.HasPrefix(sql, "EXPLAIN"):
					if h.primaryQueryErr.Load() {
						_ = primarySrvIO.WritePacket(pnet.MakeErrPacket(mysql.NewDefaultError(1146, "Table 'test.missing' doesn't exist")), true)
						continue
					}
					pkts := makePrimaryResultSetPackets("a", "hello", 0)
					for i, pkt := range pkts {
						_ = primarySrvIO.WritePacket(pkt, i == len(pkts)-1)
					}

				default:
					_ = primarySrvIO.WritePacket(makePrimaryOK(0x0002, 0), true)
				}

			default:
				_ = primarySrvIO.WritePacket(makePrimaryOK(0x0002, 0), true)
			}
		}
	}()

	bcCfg := &BCConfig{ShadowMgr: shadowMgr}
	bcCfg.check()
	mgr := NewBackendConnManager(lg.Named("mgr"), nil, nil, 1002, bcCfg, nil)
	mgr.authenticator.user = "root"
	mgr.authenticator.dbname = "test"
	mgr.authenticator.capability = pnet.ClientProtocol41 | pnet.ClientSecureConnection | pnet.ClientPluginAuth | pnet.ClientDeprecateEOF | pnet.ClientConnectWithDB
	mgr.cmdProcessor.capability = mgr.authenticator.capability
	mgr.clientIO = clientIO
	mgr.publishBackend(primaryIO, nil)
	mgr.shadowSess = newShadowSession(context.Background(), shadowMgr, lg.Named("shadow_sess"), 1002)
	h.mgr = mgr
	t.Cleanup(func() {
		mgr.shadowSess.Close()
	})
	return h
}

func (h *shadowTestHarness) runCmd(req []byte, expectPackets int) {
	h.t.Helper()
	h.clientIO.ResetSequence()
	h.clientAppIO.ResetSequence()
	done := make(chan error, 1)
	go func() {
		for range expectPackets {
			if _, err := h.clientAppIO.ReadPacket(); err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()
	cmd := pnet.Command(req[0])
	ec := h.mgr.shadowSess.prepareCommand(cmd, req, false, h.mgr.cmdProcessor, h.primaryIO)
	_, err := h.mgr.cmdProcessor.executeCmd(req, h.clientIO, h.primaryIO, false, false)
	require.NoError(h.t, <-done)
	h.mgr.shadowSess.finishCommand(context.Background(), ec, err, 0, 0, h.mgr, h.primaryIO)
}

func TestShadowSessionResyncBackoffAnd8146Pause(t *testing.T) {
	h := newShadowTestHarness(t, nil)
	now := time.Date(2026, 12, 8, 8, 0, 0, 0, time.UTC)
	h.mgr.shadowSess.nowFunc = func() time.Time { return now }

	// 1. MySQL 8146 pauses resync permanently until an unpinning/reset statement runs.
	h.primaryErr8146.Store(true)
	h.runCmd(pnet.MakeQueryPacket("SELECT a FROM t WHERE k = 1"), 4)
	require.Equal(t, int32(1), h.showStateHits.Load())
	require.True(t, h.mgr.shadowSess.resyncPausedBy8146)

	for range 5 {
		now = now.Add(2 * time.Minute)
		h.runCmd(pnet.MakeQueryPacket("SELECT a FROM t WHERE k = 1"), 4)
	}
	require.Equal(t, int32(1), h.showStateHits.Load(), "8146 must not storm SHOW SESSION_STATES")

	// UNLOCK TABLES lifts 8146 pause and allows resync to proceed.
	h.primaryErr8146.Store(false)
	h.runCmd(pnet.MakeQueryPacket("UNLOCK TABLES"), 1)
	require.False(t, h.mgr.shadowSess.resyncPausedBy8146)
	require.Equal(t, int32(2), h.showStateHits.Load())

	// 2. Generic failure uses exponential backoff (1s -> 2s -> 4s).
	h.mgr.shadowSess.sessionDirtyNeedsResync = true
	h.primaryErrGeneric.Store(true)
	h.runCmd(pnet.MakeQueryPacket("SELECT a FROM t WHERE k = 2"), 4)
	require.Equal(t, int32(3), h.showStateHits.Load())
	require.Equal(t, time.Second, h.mgr.shadowSess.resyncBackoff)

	// Within 1s backoff window: no SHOW SESSION_STATES issued.
	now = now.Add(500 * time.Millisecond)
	h.runCmd(pnet.MakeQueryPacket("SELECT a FROM t WHERE k = 2"), 4)
	require.Equal(t, int32(3), h.showStateHits.Load())

	// After 1s backoff expires: retry executes and doubles backoff to 2s.
	now = now.Add(600 * time.Millisecond)
	h.runCmd(pnet.MakeQueryPacket("SELECT a FROM t WHERE k = 2"), 4)
	require.Equal(t, int32(4), h.showStateHits.Load())
	require.Equal(t, 2*time.Second, h.mgr.shadowSess.resyncBackoff)

	// 3. Shadow bindings 1235 error pauses resync until COM_RESET_CONNECTION.
	h.primaryErrGeneric.Store(false)
	h.shadowSrv.failBindings.Store(true)
	now = now.Add(3 * time.Second)
	h.runCmd(pnet.MakeQueryPacket("SELECT a FROM t WHERE k = 3"), 4)
	require.Eventually(t, func() bool {
		return h.mgr.shadowSess.workerBlockedBindings.Load()
	}, 2*time.Second, 10*time.Millisecond)

	hitsBeforeBindings := h.showStateHits.Load()
	for range 5 {
		now = now.Add(2 * time.Minute)
		h.runCmd(pnet.MakeQueryPacket("SELECT a FROM t WHERE k = 3"), 4)
	}
	require.True(t, h.mgr.shadowSess.resyncPausedByBindings)
	require.Equal(t, hitsBeforeBindings, h.showStateHits.Load(), "bindings 1235 must pause SHOW SESSION_STATES")

	// COM_RESET_CONNECTION clears bindings pause and triggers clean resync.
	h.shadowSrv.failBindings.Store(false)
	h.runCmd([]byte{pnet.ComResetConnection.Byte()}, 1)
	require.False(t, h.mgr.shadowSess.resyncPausedByBindings)
	require.Equal(t, hitsBeforeBindings+1, h.showStateHits.Load())
}

func TestShadowSessionDisableEnableResync(t *testing.T) {
	h := newShadowTestHarness(t, nil)

	// Attach while enabled.
	h.runCmd(pnet.MakeQueryPacket("SELECT a FROM t WHERE k = 1"), 4)
	require.Eventually(t, func() bool {
		cmds := h.shadowSrv.recorded()
		return len(cmds) >= 2 && cmds[len(cmds)-1].cmd == shadow.ComShadowExec
	}, 2*time.Second, 10*time.Millisecond)

	// Disable shadow and mutate primary DB while disabled.
	h.cfgGetter.mu.Lock()
	h.cfgGetter.cfg.Shadow.Enabled = false
	h.cfgGetter.mu.Unlock()
	h.primaryStateJSON.Store(`{"current-db":"db2"}`)
	h.runCmd(pnet.MakeQueryPacket("USE db2"), 1)
	require.False(t, h.mgr.shadowSess.attached)
	require.True(t, h.mgr.shadowSess.seenDisabled)

	// Re-enable shadow: first command triggers fresh SHOW SESSION_STATES -> COM_RESET_CONNECTION + SET SESSION_STATES.
	h.cfgGetter.mu.Lock()
	h.cfgGetter.cfg.Shadow.Enabled = true
	h.cfgGetter.mu.Unlock()
	cmdsBefore := len(h.shadowSrv.recorded())
	h.runCmd(pnet.MakeQueryPacket("SELECT a FROM t WHERE k = 2"), 4)
	require.Equal(t, "db2", h.mgr.shadowSess.currentDB)

	// Subsequent command compares cleanly against refreshed db2 session.
	h.runCmd(pnet.MakeQueryPacket("SELECT a FROM t WHERE k = 3"), 4)
	require.Eventually(t, func() bool {
		cmds := h.shadowSrv.recorded()[cmdsBefore:]
		return len(cmds) >= 3 && cmds[len(cmds)-1].cmd == shadow.ComShadowExec
	}, 2*time.Second, 10*time.Millisecond)
	newCmds := h.shadowSrv.recorded()[cmdsBefore:]
	require.Equal(t, pnet.ComResetConnection.Byte(), newCmds[0].cmd)
	require.Contains(t, string(newCmds[1].payload[1:]), `"current-db":"db2"`)
	require.Equal(t, shadow.ComShadowExec, newCmds[2].cmd)
}

func TestShadowSessionResyncNoDoubleStateSync(t *testing.T) {
	h := newShadowTestHarness(t, nil)

	// Initial attach.
	h.runCmd(pnet.MakeQueryPacket("SELECT a FROM t WHERE k = 1"), 4)
	require.Eventually(t, func() bool {
		return len(h.shadowSrv.recorded()) >= 2
	}, 2*time.Second, 10*time.Millisecond)

	// Force resync pending, then execute a state-sync SET statement.
	h.mgr.shadowSess.sessionDirtyNeedsResync = true
	cmdsBefore := len(h.shadowSrv.recorded())
	h.runCmd(pnet.MakeQueryPacket("SET @a = @a + 1"), 1)

	require.Eventually(t, func() bool {
		return len(h.shadowSrv.recorded()) >= cmdsBefore+2
	}, 2*time.Second, 10*time.Millisecond)
	time.Sleep(50 * time.Millisecond)

	// Shadow must see ONLY COM_RESET_CONNECTION + SET SESSION_STATES, NOT a second SET @a = @a + 1.
	cmds := h.shadowSrv.recorded()[cmdsBefore:]
	require.Len(t, cmds, 2)
	require.Equal(t, pnet.ComResetConnection.Byte(), cmds[0].cmd)
	require.Contains(t, string(cmds[1].payload[1:]), "SET SESSION_STATES")
}

func TestShadowSessionWorkerDirtyDropsQueuedCompares(t *testing.T) {
	h := newShadowTestHarness(t, nil)

	// Initial attach.
	h.runCmd(pnet.MakeQueryPacket("SELECT a FROM t WHERE k = 1"), 4)
	require.Eventually(t, func() bool {
		return len(h.shadowSrv.recorded()) >= 2
	}, 2*time.Second, 10*time.Millisecond)

	// Pause shadow, fail the next SET on shadow, and queue SET + SELECT back-to-back.
	h.shadowSrv.failNonStateSet.Store(true)
	h.shadowSrv.pause()
	cmdsBefore := len(h.shadowSrv.recorded())
	h.runCmd(pnet.MakeQueryPacket("SET @x = 1"), 1)
	h.runCmd(pnet.MakeQueryPacket("SELECT a FROM t WHERE k = 2"), 4)

	h.shadowSrv.resume()
	require.Eventually(t, func() bool {
		return len(h.mgr.shadowSess.taskCh) == 0 && h.mgr.shadowSess.connQueueBytes.Load() == 0
	}, 2*time.Second, 10*time.Millisecond)
	time.Sleep(50 * time.Millisecond)

	// Only the failed SET should have reached shadow; the queued SELECT must be dropped as sync_failed.
	cmds := h.shadowSrv.recorded()[cmdsBefore:]
	require.Len(t, cmds, 1)
	require.Equal(t, pnet.ComQuery.Byte(), cmds[0].cmd)
	require.GreaterOrEqual(t, h.shadowMgr.Stats().Snapshot().DroppedOther, uint64(2))
}

func TestShadowSessionErrAndExplainSkipLastQueryInfo(t *testing.T) {
	h := newShadowTestHarness(t, func(cfg *config.Config) {
		cfg.Shadow.IncludeExplain = true
	})

	// Initial attach.
	h.runCmd(pnet.MakeQueryPacket("SELECT a FROM t WHERE k = 1"), 4)
	require.Eventually(t, func() bool {
		return len(h.shadowSrv.recorded()) >= 2
	}, 2*time.Second, 10*time.Millisecond)

	// 1. Primary ERR skips @@tidb_last_query_info (preserving SHOW ERRORS) and clears cachedTxnTS,
	// while still sending COM_SHADOW_EXEC with ResultKindERR and unpinned MaxUint64.
	h.mgr.shadowSess.cachedTxnTS = 450000000000000123
	hitsBefore := h.lastQueryInfoHits.Load()
	cmdsBefore := len(h.shadowSrv.recorded())
	h.primaryQueryErr.Store(true)
	h.runCmd(pnet.MakeQueryPacket("SELECT a FROM missing_tbl"), 1)
	h.primaryQueryErr.Store(false)

	require.Equal(t, hitsBefore, h.lastQueryInfoHits.Load(), "ERR must not query @@tidb_last_query_info")
	require.Equal(t, uint64(0), h.mgr.shadowSess.cachedTxnTS, "ERR must clear cachedTxnTS")
	require.Eventually(t, func() bool {
		return len(h.shadowSrv.recorded()) > cmdsBefore
	}, 2*time.Second, 10*time.Millisecond)
	errExec := h.shadowSrv.recorded()[len(h.shadowSrv.recorded())-1].payload
	require.Equal(t, shadow.ComShadowExec, errExec[0])
	hdr := errExec[1 : 1+shadow.ShadowEnvelopeHeaderLen]
	require.Equal(t, uint8(0), hdr[1]&shadow.FlagTsPinned)
	require.Equal(t, uint64(math.MaxUint64), binary.LittleEndian.Uint64(hdr[2:10]))
	require.Equal(t, shadow.ResultKindERR, hdr[10])

	// 2. EXPLAIN skips @@tidb_last_query_info and sends read_ts=0, pinned (non-KV).
	hitsBefore = h.lastQueryInfoHits.Load()
	cmdsBefore = len(h.shadowSrv.recorded())
	h.runCmd(pnet.MakeQueryPacket("EXPLAIN SELECT a FROM t WHERE k = 1"), 4)
	require.Equal(t, hitsBefore, h.lastQueryInfoHits.Load(), "EXPLAIN must not query @@tidb_last_query_info")
	require.Eventually(t, func() bool {
		return len(h.shadowSrv.recorded()) > cmdsBefore
	}, 2*time.Second, 10*time.Millisecond)
	expExec := h.shadowSrv.recorded()[len(h.shadowSrv.recorded())-1].payload
	require.Equal(t, shadow.ComShadowExec, expExec[0])
	hdr = expExec[1 : 1+shadow.ShadowEnvelopeHeaderLen]
	require.Equal(t, shadow.FlagTsPinned, hdr[1]&shadow.FlagTsPinned)
	require.Equal(t, uint64(0), binary.LittleEndian.Uint64(hdr[2:10]))
}

func TestShadowSessionCloseNonBlockingOnHungShadow(t *testing.T) {
	h := newShadowTestHarness(t, func(cfg *config.Config) {
		cfg.Shadow.ExecTimeout = 10 * time.Second
	})
	h.shadowSrv.inExecCh = make(chan struct{}, 4)

	// Attach first.
	h.runCmd(pnet.MakeQueryPacket("SELECT a FROM t WHERE k = 1"), 4)
	require.Eventually(t, func() bool {
		return len(h.shadowSrv.recorded()) >= 2
	}, 2*time.Second, 10*time.Millisecond)

	// Hang the shadow server mid-COM_SHADOW_EXEC and verify Close() returns quickly.
	h.shadowSrv.pause()
	h.runCmd(pnet.MakeQueryPacket("SELECT a FROM t WHERE k = 2"), 4)
	select {
	case <-h.shadowSrv.inExecCh:
	case <-time.After(2 * time.Second):
		t.Fatal("shadow server did not receive hung COM_SHADOW_EXEC")
	}

	start := time.Now()
	h.mgr.shadowSess.Close()
	require.Less(t, time.Since(start), time.Second, "Close() must interrupt hung shadow I/O immediately")
}

func TestShadowSessionEmptyReplyNoByteLeak(t *testing.T) {
	h := newShadowTestHarness(t, nil)

	// Initial attach.
	h.runCmd(pnet.MakeQueryPacket("SELECT a FROM t WHERE k = 1"), 4)
	require.Eventually(t, func() bool {
		return len(h.shadowSrv.recorded()) >= 2
	}, 2*time.Second, 10*time.Millisecond)

	// Shadow returns an empty 0-byte reply payload: must not panic and must release queue bytes.
	h.shadowSrv.sendEmptyOnShadow.Store(true)
	h.runCmd(pnet.MakeQueryPacket("SELECT a FROM t WHERE k = 2"), 4)
	require.Eventually(t, func() bool {
		return h.mgr.shadowSess.connQueueBytes.Load() == 0 && h.shadowMgr.globalQueueBytes.Load() == 0 &&
			h.shadowMgr.Stats().Snapshot().DroppedOther >= 1
	}, 2*time.Second, 10*time.Millisecond)
}

func TestShadowSessionShortErrPacketKeepsWorkerAlive(t *testing.T) {
	h := newShadowTestHarness(t, nil)

	// Initial attach.
	h.runCmd(pnet.MakeQueryPacket("SELECT a FROM t WHERE k = 1"), 4)
	require.Eventually(t, func() bool {
		return len(h.shadowSrv.recorded()) >= 2
	}, 2*time.Second, 10*time.Millisecond)

	// Pause shadow, configure a truncated 1-byte ERR packet ({0xff}), and queue 4 compares.
	// The worker must not panic/exit; all queued tasks must drain and release globalQueueBytes.
	h.shadowSrv.sendShortErr.Store(true)
	h.shadowSrv.pause()
	for i := range 4 {
		h.runCmd(pnet.MakeQueryPacket("SELECT a FROM t WHERE k = "+string(rune('2'+i))), 4)
	}
	h.shadowSrv.resume()

	require.Eventually(t, func() bool {
		return len(h.mgr.shadowSess.taskCh) == 0 &&
			h.mgr.shadowSess.connQueueBytes.Load() == 0 &&
			h.shadowMgr.globalQueueBytes.Load() == 0 &&
			h.shadowMgr.Stats().Snapshot().DroppedOther >= 4
	}, 2*time.Second, 10*time.Millisecond)
}

func TestShadowSessionRepeatedRejectedSetBacksOff(t *testing.T) {
	h := newShadowTestHarness(t, nil)
	now := time.Date(2026, 12, 8, 9, 0, 0, 0, time.UTC)
	h.mgr.shadowSess.nowFunc = func() time.Time { return now }

	// Initial attach.
	h.runCmd(pnet.MakeQueryPacket("SELECT a FROM t WHERE k = 1"), 4)
	require.Eventually(t, func() bool {
		return len(h.shadowSrv.recorded()) >= 2
	}, 2*time.Second, 10*time.Millisecond)
	hitsAfterAttach := h.showStateHits.Load()

	// Shadow rejects every SET; 10 rapid SET+SELECT cycles must back off instead of issuing 10 SHOW SESSION_STATES.
	h.shadowSrv.failNonStateSet.Store(true)
	for range 10 {
		h.runCmd(pnet.MakeQueryPacket("SET @unsupported_var = 1"), 1)
		require.Eventually(t, func() bool {
			return len(h.mgr.shadowSess.taskCh) == 0 && h.mgr.shadowSess.connQueueBytes.Load() == 0
		}, 2*time.Second, 10*time.Millisecond)
		h.runCmd(pnet.MakeQueryPacket("SELECT a FROM t WHERE k = 2"), 4)
	}
	extraHits := h.showStateHits.Load() - hitsAfterAttach
	require.LessOrEqual(t, extraHits, int32(2), "repeated rejected SETs must back off SHOW SESSION_STATES")
}

func TestShadowSessionFollowUpNits(t *testing.T) {
	t.Run("txReadTSActive clears after autocommit KV read so MaxTS fast path resumes", func(t *testing.T) {
		h := newShadowTestHarness(t, nil)
		// Attach and warm a known MaxTS template.
		h.runCmd(pnet.MakeQueryPacket("SELECT a FROM t WHERE id = 1"), 4)
		require.Eventually(t, func() bool {
			return len(h.shadowSrv.recorded()) >= 2
		}, 2*time.Second, 10*time.Millisecond)
		key := h.mgr.shadowSess.currentDB + "\x00q:" + parser.Normalize("SELECT a FROM t WHERE id = 1", "ON")
		h.mgr.shadowSess.knownMaxTSTemplates[key] = 1

		// SET TRANSACTION READ ONLY AS OF TIMESTAMP sets txReadTSActive=true.
		h.runCmd(pnet.MakeQueryPacket("SET TRANSACTION READ ONLY AS OF TIMESTAMP '2026-01-01 00:00:00'"), 1)
		require.True(t, h.mgr.shadowSess.txReadTSActive)
		// Re-populate template cache (the SET cleared it) to test the fast path directly.
		h.mgr.shadowSess.knownMaxTSTemplates[key] = 1

		hitsBefore := h.lastQueryInfoHits.Load()
		// First autocommit KV read must query @@tidb_last_query_info (gets finite TS > 0) and then clear txReadTSActive.
		h.runCmd(pnet.MakeQueryPacket("SELECT a FROM t WHERE id = 2"), 4)
		require.Equal(t, hitsBefore+1, h.lastQueryInfoHits.Load())
		require.False(t, h.mgr.shadowSess.txReadTSActive)

		// Next autocommit point-get uses knownMaxTSTemplates with 0 extra @@tidb_last_query_info RTTs.
		h.mgr.shadowSess.knownMaxTSTemplates[key] = 1
		h.runCmd(pnet.MakeQueryPacket("SELECT a FROM t WHERE id = 3"), 4)
		require.Equal(t, hitsBefore+1, h.lastQueryInfoHits.Load())
	})

	t.Run("mixed SET GLOBAL + SESSION updates local tracking and resyncs without sending SET GLOBAL to shadow", func(t *testing.T) {
		h := newShadowTestHarness(t, nil)
		h.runCmd(pnet.MakeQueryPacket("SELECT a FROM t WHERE k = 1"), 4)
		require.Eventually(t, func() bool {
			return len(h.shadowSrv.recorded()) >= 2
		}, 2*time.Second, 10*time.Millisecond)

		hitsBefore := h.showStateHits.Load()
		cmdsBefore := len(h.shadowSrv.recorded())
		h.primaryStateJSON.Store(`{"current-db":"test","sys-vars":{"tidb_snapshot":"2026-01-01 00:00:00"}}`)
		h.runCmd(pnet.MakeQueryPacket("SET GLOBAL max_connections = 100, SESSION tidb_snapshot = '2026-01-01 00:00:00'"), 1)
		require.Equal(t, "2026-01-01 00:00:00", h.mgr.shadowSess.tidbSnapshot)
		require.Equal(t, hitsBefore+1, h.showStateHits.Load(), "mixed SET GLOBAL+SESSION must resync via SHOW SESSION_STATES")

		require.Eventually(t, func() bool {
			return len(h.shadowSrv.recorded()) >= cmdsBefore+2
		}, 2*time.Second, 10*time.Millisecond)
		for _, rec := range h.shadowSrv.recorded()[cmdsBefore:] {
			require.NotContains(t, string(rec.payload), "SET GLOBAL", "SET GLOBAL must never be forwarded directly to shadow")
		}

		// Also verify observeSetStatement itself updates local tracking even without resync (e.g. inside explicit txn).
		sLocal := &shadowSession{knownMaxTSTemplates: make(map[string]uint32)}
		sLocal.observeSetStatement("SET GLOBAL max_connections = 100, SESSION tidb_snapshot = '2026-02-02 00:00:00'")
		require.Equal(t, "2026-02-02 00:00:00", sLocal.tidbSnapshot)
	})

	t.Run("planner-affecting session SET clears knownMaxTSTemplates while autocommit and user vars preserve it", func(t *testing.T) {
		s := &shadowSession{knownMaxTSTemplates: make(map[string]uint32)}
		s.knownMaxTSTemplates["test\x00select `a` from `t` where `id` = ?"] = 5

		s.observeSetStatement("SET autocommit = 1")
		require.Len(t, s.knownMaxTSTemplates, 1)

		s.observeSetStatement("SET @user_var = 42")
		require.Len(t, s.knownMaxTSTemplates, 1)

		s.observeSetStatement("SET SESSION tidb_isolation_read_engines = 'tiflash'")
		require.Empty(t, s.knownMaxTSTemplates)
	})

	t.Run("SET tidb_snapshot preserves txReadTSActive on empty/DEFAULT and clears on non-empty", func(t *testing.T) {
		s := &shadowSession{knownMaxTSTemplates: make(map[string]uint32), txReadTSActive: true}
		s.observeSetStatement("SET tidb_snapshot = ''")
		require.True(t, s.txReadTSActive)
		s.observeSetStatement("SET tidb_snapshot = DEFAULT")
		require.True(t, s.txReadTSActive)

		s.observeSetStatement("SET tidb_snapshot = '0'")
		require.False(t, s.txReadTSActive)
		require.Equal(t, "", s.tidbSnapshot)

		s.txReadTSActive = true
		s.observeSetStatement("SET tidb_snapshot = '2026-01-01 00:00:00'")
		require.False(t, s.txReadTSActive)
		require.Equal(t, "2026-01-01 00:00:00", s.tidbSnapshot)
	})
}
