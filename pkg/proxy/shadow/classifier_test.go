// Copyright 2026 PingCAP, Inc.
// SPDX-License-Identifier: Apache-2.0

package shadow

import (
	"encoding/binary"
	"sync"
	"testing"

	"github.com/pingcap/tidb/pkg/parser/ast"
	pmysql "github.com/pingcap/tidb/pkg/parser/mysql"
	pnet "github.com/pingcap/tiproxy/pkg/proxy/net"
	"github.com/stretchr/testify/require"
)

func TestClassifierMatrix(t *testing.T) {
	c := NewClassifier()

	defaultOpts := ClassifyOptions{
		IncludeExplain:   false,
		InExplicitTxn:    false,
		TxnDirty:         false,
		AllowExplicitTxn: true,
	}

	t.Run("category A compare reads and parser quirks", func(t *testing.T) {
		cases := []struct {
			name        string
			sql         string
			opts        ClassifyOptions
			wantPointEq bool
			wantCalc    bool
		}{
			{name: "simple select", sql: "SELECT 1", opts: defaultOpts},
			{name: "hash comment before select", sql: "# comment\nSELECT a FROM t WHERE id = 1", opts: defaultOpts, wantPointEq: true},
			{name: "optimizer hint", sql: "SELECT /*+ USE_INDEX(t, idx) */ a FROM t WHERE id = 42", opts: defaultOpts, wantPointEq: true},
			{name: "conditional comment", sql: "SELECT /*T![clustered_index] 1 */ a FROM t WHERE id = 1 AND k = 2", opts: defaultOpts, wantPointEq: true},
			{name: "backtick ident", sql: "SELECT `select` FROM `from` WHERE `id` = ?", opts: defaultOpts, wantPointEq: true},
			{name: "union set opr", sql: "SELECT 1 UNION ALL SELECT 2", opts: defaultOpts},
			{name: "cte read", sql: "WITH cte AS (SELECT id FROM t) SELECT * FROM cte", opts: defaultOpts},
			{name: "join not single table point eq", sql: "SELECT t1.a FROM t1 JOIN t2 ON t1.id = t2.id WHERE t1.id = 1", opts: defaultOpts, wantPointEq: false},
			{name: "range not point eq", sql: "SELECT a FROM t WHERE id > 1", opts: defaultOpts, wantPointEq: false},
			{name: "aggregate not point eq", sql: "SELECT COUNT(*) FROM t WHERE id = 1", opts: defaultOpts, wantPointEq: false},
			{name: "sql_calc_found_rows flagged", sql: "SELECT SQL_CALC_FOUND_ROWS a FROM t WHERE id = 1", opts: defaultOpts, wantPointEq: true, wantCalc: true},
			{
				name:        "ansi quotes sql_mode",
				sql:         `SELECT "col1" FROM "t" WHERE "id" = 1`,
				opts:        ClassifyOptions{SQLMode: pmysql.ModeANSIQuotes, AllowExplicitTxn: true},
				wantPointEq: true,
			},
			{
				name:        "clean explicit txn read allowed",
				sql:         "SELECT a FROM t WHERE id = 1",
				opts:        ClassifyOptions{InExplicitTxn: true, TxnDirty: false, AllowExplicitTxn: true},
				wantPointEq: false, // explicit txn never uses MaxTS
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				res := c.ClassifySQL(tc.sql, tc.opts)
				require.Equal(t, ShadowClassCompare, res.Class, "sql=%s res=%+v", tc.sql, res)
				require.Equal(t, tc.wantPointEq, res.IsSingleTablePointEq, "sql=%s", tc.sql)
				require.Equal(t, tc.wantCalc, res.HasCalcFoundRows, "sql=%s", tc.sql)
			})
		}
	})

	t.Run("explain gating", func(t *testing.T) {
		res := c.ClassifySQL("EXPLAIN SELECT * FROM t", ClassifyOptions{IncludeExplain: false})
		require.Equal(t, ShadowClassExclude, res.Class)
		require.Equal(t, SkipReasonUnsupportedCmd, res.SkipReason)

		res = c.ClassifySQL("EXPLAIN SELECT * FROM t", ClassifyOptions{IncludeExplain: true})
		require.Equal(t, ShadowClassCompare, res.Class)

		// EXPLAIN ANALYZE INSERT mutates data -> excluded & marks txn dirty.
		res = c.ClassifySQL("EXPLAIN ANALYZE INSERT INTO t VALUES (1)", ClassifyOptions{IncludeExplain: true})
		require.Equal(t, ShadowClassExclude, res.Class)
		require.Equal(t, SkipReasonWrite, res.SkipReason)
		require.True(t, res.MarksTxnDirty)

		// EXPLAIN t (DESCRIBE) is metadata/system -> excluded.
		res = c.ClassifySQL("EXPLAIN t", ClassifyOptions{IncludeExplain: true})
		require.Equal(t, ShadowClassExclude, res.Class)
		require.Equal(t, SkipReasonSystemTable, res.SkipReason)
	})

	t.Run("category B state sync", func(t *testing.T) {
		stateSQLs := []struct {
			sql    string
			starts bool
			ends   bool
		}{
			{sql: "USE test"},
			{sql: "SET NAMES utf8mb4"},
			{sql: "SET CHARACTER SET utf8mb4"},
			{sql: "SET @x = 1"},
			{sql: "SET autocommit = 0"},
			{sql: "SET SESSION tidb_isolation_read_engines = 'tikv'"},
			{sql: "SET TRANSACTION ISOLATION LEVEL READ COMMITTED"},
			{sql: "PREPARE s1 FROM 'SELECT ?'"},
			{sql: "DEALLOCATE PREPARE s1"},
			{sql: "BEGIN", starts: true},
			{sql: "START TRANSACTION", starts: true},
			{sql: "COMMIT", ends: true},
			{sql: "ROLLBACK", ends: true},
		}
		for _, tc := range stateSQLs {
			res := c.ClassifySQL(tc.sql, defaultOpts)
			require.Equal(t, ShadowClassStateSync, res.Class, "sql=%s res=%+v", tc.sql, res)
			require.Equal(t, tc.starts, res.StartsTxn, "sql=%s", tc.sql)
			require.Equal(t, tc.ends, res.EndsTxn, "sql=%s", tc.sql)
		}

		// SET GLOBAL is excluded as write, never mirrored to tidb-rs.
		res := c.ClassifySQL("SET GLOBAL max_connections = 100", defaultOpts)
		require.Equal(t, ShadowClassExclude, res.Class)
		require.Equal(t, SkipReasonWrite, res.SkipReason)
	})

	t.Run("category C exclude", func(t *testing.T) {
		cases := []struct {
			sql        string
			opts       ClassifyOptions
			wantReason string
			wantDirty  bool
		}{
			{sql: "INSERT INTO t VALUES (1)", opts: defaultOpts, wantReason: SkipReasonWrite, wantDirty: true},
			{sql: "UPDATE t SET a = 2 WHERE id = 1", opts: defaultOpts, wantReason: SkipReasonWrite, wantDirty: true},
			{sql: "DELETE FROM t WHERE id = 1", opts: defaultOpts, wantReason: SkipReasonWrite, wantDirty: true},
			{sql: "REPLACE INTO t VALUES (1)", opts: defaultOpts, wantReason: SkipReasonWrite, wantDirty: true},
			{sql: "CREATE TABLE t2 (id INT)", opts: defaultOpts, wantReason: SkipReasonWrite, wantDirty: true},
			{sql: "ALTER TABLE t ADD COLUMN b INT", opts: defaultOpts, wantReason: SkipReasonWrite, wantDirty: true},
			{sql: "SELECT * FROM t FOR UPDATE", opts: defaultOpts, wantReason: SkipReasonWrite, wantDirty: true},
			{sql: "SELECT * FROM t FOR SHARE", opts: defaultOpts, wantReason: SkipReasonWrite, wantDirty: true},
			{sql: "SELECT * FROM t LOCK IN SHARE MODE", opts: defaultOpts, wantReason: SkipReasonWrite, wantDirty: true},
			{sql: "SELECT * FROM t INTO OUTFILE '/tmp/x'", opts: defaultOpts, wantReason: SkipReasonWrite, wantDirty: true},
			{sql: "SELECT 1; INSERT INTO t VALUES (1)", opts: defaultOpts, wantReason: SkipReasonMultiStmt, wantDirty: true},
			{sql: "SELECT 1; SELECT 2", opts: defaultOpts, wantReason: SkipReasonMultiStmt, wantDirty: false},
			{sql: "SHOW TABLES", opts: defaultOpts, wantReason: SkipReasonSystemTable},
			{sql: "SHOW PROCESSLIST", opts: defaultOpts, wantReason: SkipReasonSystemTable},
			{sql: "SELECT * FROM information_schema.tables", opts: defaultOpts, wantReason: SkipReasonSystemTable},
			{sql: "SELECT * FROM performance_schema.events_statements_summary_by_digest", opts: defaultOpts, wantReason: SkipReasonSystemTable},
			{sql: "SELECT * FROM metrics_schema.up", opts: defaultOpts, wantReason: SkipReasonSystemTable},
			{sql: "SELECT LAST_INSERT_ID()", opts: defaultOpts, wantReason: SkipReasonSideEffectFunc},
			{sql: "SELECT FOUND_ROWS()", opts: defaultOpts, wantReason: SkipReasonSideEffectFunc},
			{sql: "SELECT ROW_COUNT()", opts: defaultOpts, wantReason: SkipReasonSideEffectFunc},
			{sql: "SELECT CONNECTION_ID()", opts: defaultOpts, wantReason: SkipReasonSideEffectFunc},
			{sql: "SELECT @@tidb_last_query_info", opts: defaultOpts, wantReason: SkipReasonSideEffectFunc},
			{sql: "SELECT @@warning_count", opts: defaultOpts, wantReason: SkipReasonSideEffectFunc},
			{sql: "SELECT @@last_plan_from_cache", opts: defaultOpts, wantReason: SkipReasonSideEffectFunc},
			{sql: "SELECT a FROM t WHERE id = 1", opts: ClassifyOptions{InExplicitTxn: true, TxnDirty: true, AllowExplicitTxn: true}, wantReason: SkipReasonDirtyTxn},
			{sql: "SELECT a FROM t WHERE id = 1", opts: ClassifyOptions{InExplicitTxn: true, TxnDirty: false, AllowExplicitTxn: false}, wantReason: SkipReasonExplicitTxn},
			{sql: "ROLLBACK TO SAVEPOINT sp1", opts: defaultOpts, wantReason: SkipReasonWrite, wantDirty: true},
		}
		for _, tc := range cases {
			res := c.ClassifySQL(tc.sql, tc.opts)
			require.Equal(t, ShadowClassExclude, res.Class, "sql=%s res=%+v", tc.sql, res)
			require.Equal(t, tc.wantReason, res.SkipReason, "sql=%s", tc.sql)
			require.Equal(t, tc.wantDirty, res.MarksTxnDirty, "sql=%s", tc.sql)
		}
	})

	t.Run("category D pin session", func(t *testing.T) {
		cases := []struct {
			sql             string
			wantPinReason   string
			wantRecoverable bool
			wantMayUnpin    bool
		}{
			{sql: "CREATE TEMPORARY TABLE tmp (id INT)", wantPinReason: PinReasonTempTable, wantRecoverable: false},
			{sql: "LOCK TABLES t READ", wantPinReason: PinReasonLockTables, wantRecoverable: false},
			{sql: "SELECT GET_LOCK('k', 1)", wantPinReason: PinReasonAdvisoryLock, wantRecoverable: false},
			{sql: "SELECT RELEASE_LOCK('k')", wantPinReason: PinReasonAdvisoryLock, wantRecoverable: false, wantMayUnpin: true},
			{sql: "SELECT RELEASE_ALL_LOCKS()", wantPinReason: PinReasonAdvisoryLock, wantRecoverable: false, wantMayUnpin: true},
			{sql: "DO GET_LOCK('k', 1)", wantPinReason: PinReasonAdvisoryLock, wantRecoverable: false},
			{sql: "SELECT @v := a FROM t WHERE id = 1", wantPinReason: PinReasonUserVarAssign, wantRecoverable: true},
			{sql: "DO @v := 1", wantPinReason: PinReasonUserVarAssign, wantRecoverable: true},
		}
		for _, tc := range cases {
			res := c.ClassifySQL(tc.sql, defaultOpts)
			require.Equal(t, ShadowClassPinSession, res.Class, "sql=%s res=%+v", tc.sql, res)
			require.Equal(t, tc.wantPinReason, res.PinReason, "sql=%s", tc.sql)
			require.Equal(t, tc.wantRecoverable, res.PinRecoverableAtTxn, "sql=%s", tc.sql)
			require.Equal(t, tc.wantMayUnpin, res.MayUnpinSession, "sql=%s", tc.sql)
		}

		// Direct AST check for SelectIntoVars (if parser ever produces it).
		intoVarStmt := &ast.SelectStmt{
			SelectIntoOpt: &ast.SelectIntoOption{Tp: ast.SelectIntoVars},
		}
		intoVarRes := c.classifySingleStmt(intoVarStmt, defaultOpts)
		require.Equal(t, ShadowClassPinSession, intoVarRes.Class)
		require.Equal(t, PinReasonUserVarAssign, intoVarRes.PinReason)
		require.True(t, intoVarRes.PinRecoverableAtTxn)

		// DROP TEMPORARY TABLE and UNLOCK TABLES set MayUnpinSession.
		res := c.ClassifySQL("DROP TEMPORARY TABLE tmp", defaultOpts)
		require.Equal(t, ShadowClassExclude, res.Class)
		require.True(t, res.MayUnpinSession)

		res = c.ClassifySQL("UNLOCK TABLES", defaultOpts)
		require.Equal(t, ShadowClassExclude, res.Class)
		require.True(t, res.MayUnpinSession)
	})

	t.Run("command level classification", func(t *testing.T) {
		require.Equal(t, ShadowClassStateSync, c.ClassifyCommand(pnet.ComInitDB, []byte{pnet.ComInitDB.Byte(), 't'}, defaultOpts).Class)
		require.Equal(t, ShadowClassStateSync, c.ClassifyCommand(pnet.ComStmtPrepare, []byte{pnet.ComStmtPrepare.Byte(), 'S'}, defaultOpts).Class)
		require.Equal(t, ShadowClassStateSync, c.ClassifyCommand(pnet.ComStmtClose, []byte{pnet.ComStmtClose.Byte(), 1, 0, 0, 0}, defaultOpts).Class)
		require.Equal(t, ShadowClassStateSync, c.ClassifyCommand(pnet.ComStmtReset, []byte{pnet.ComStmtReset.Byte(), 1, 0, 0, 0}, defaultOpts).Class)

		resetRes := c.ClassifyCommand(pnet.ComResetConnection, []byte{pnet.ComResetConnection.Byte()}, defaultOpts)
		require.Equal(t, ShadowClassStateSync, resetRes.Class)
		require.True(t, resetRes.ResetsSession)

		changeUserRes := c.ClassifyCommand(pnet.ComChangeUser, []byte{pnet.ComChangeUser.Byte()}, defaultOpts)
		require.Equal(t, ShadowClassStateSync, changeUserRes.Class)
		require.True(t, changeUserRes.ResetsSession)

		longDataRes := c.ClassifyCommand(pnet.ComStmtSendLongData, []byte{pnet.ComStmtSendLongData.Byte(), 1, 0, 0, 0}, defaultOpts)
		require.Equal(t, ShadowClassExclude, longDataRes.Class)
		require.Equal(t, SkipReasonCursorOrLongData, longDataRes.SkipReason)

		fetchRes := c.ClassifyCommand(pnet.ComStmtFetch, []byte{pnet.ComStmtFetch.Byte(), 1, 0, 0, 0}, defaultOpts)
		require.Equal(t, ShadowClassExclude, fetchRes.Class)
		require.Equal(t, SkipReasonCursorOrLongData, fetchRes.SkipReason)

		// COM_STMT_EXECUTE without prepared SQL fails closed in ClassifyCommand.
		execPkt := make([]byte, 10)
		execPkt[0] = pnet.ComStmtExecute.Byte()
		binary.LittleEndian.PutUint32(execPkt[1:5], 7)
		execPkt[5] = 0x00
		cmdOnlyRes := c.ClassifyCommand(pnet.ComStmtExecute, execPkt, defaultOpts)
		require.Equal(t, ShadowClassExclude, cmdOnlyRes.Class)
		require.Equal(t, SkipReasonUnpreparedStmt, cmdOnlyRes.SkipReason)

		// COM_STMT_EXECUTE without cursor flag -> delegates to prepared SQL.
		id, ok := ExtractExecuteStmtID(execPkt)
		require.True(t, ok)
		require.Equal(t, uint32(7), id)
		execRes := c.ClassifyPreparedExecute(execPkt, "SELECT a FROM t WHERE id = ?", defaultOpts)
		require.Equal(t, ShadowClassCompare, execRes.Class)
		require.True(t, execRes.IsSingleTablePointEq)

		// Any non-zero cursor/flags byte -> excluded.
		for _, flagByte := range []byte{0x01, 0x02, 0x04} {
			execPkt[5] = flagByte
			execRes = c.ClassifyPreparedExecute(execPkt, "SELECT a FROM t WHERE id = ?", defaultOpts)
			require.Equal(t, ShadowClassExclude, execRes.Class)
			require.Equal(t, SkipReasonCursorOrLongData, execRes.SkipReason)
		}
	})
}

func TestClassifierConcurrentRace(t *testing.T) {
	c := NewClassifier()
	opts := ClassifyOptions{AllowExplicitTxn: true}

	type workload struct {
		sql       string
		wantClass StmtShadowClass
	}
	cases := []workload{
		{sql: "INSERT INTO t VALUES (1); DELETE FROM t WHERE id = 1", wantClass: ShadowClassExclude},
		{sql: "SELECT 1; SELECT 2", wantClass: ShadowClassExclude},
		{sql: "SELECT a FROM t WHERE id = 1", wantClass: ShadowClassCompare},
		{sql: "UPDATE t SET a = 2 WHERE id = 1", wantClass: ShadowClassExclude},
		{sql: "SET @x = 42", wantClass: ShadowClassStateSync},
		{sql: "SELECT @v := 1", wantClass: ShadowClassPinSession},
	}

	var wg sync.WaitGroup
	for g := range 8 {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := range 200 {
				tc := cases[(worker+i)%len(cases)]
				res := c.ClassifySQL(tc.sql, opts)
				require.Equal(t, tc.wantClass, res.Class, "sql=%s", tc.sql)
			}
		}(g)
	}
	wg.Wait()
}

func TestClassifierReviewFixes(t *testing.T) {
	c := NewClassifier()
	opts := ClassifyOptions{AllowExplicitTxn: true}

	t.Run("SET value full inspection", func(t *testing.T) {
		res := c.ClassifySQL("SET @x = NEXTVAL(seq_a)", opts)
		require.Equal(t, ShadowClassPinSession, res.Class)
		require.Equal(t, PinReasonUserVarAssign, res.PinReason)
		require.True(t, res.PinRecoverableAtTxn)
		require.True(t, res.MarksTxnDirty)

		res = c.ClassifySQL("SET @x = (SELECT a FROM t WHERE id = 1 FOR UPDATE)", ClassifyOptions{InExplicitTxn: true, AllowExplicitTxn: true})
		require.Equal(t, ShadowClassPinSession, res.Class)
		require.Equal(t, PinReasonUserVarAssign, res.PinReason)
		require.True(t, res.PinRecoverableAtTxn)
		require.True(t, res.MarksTxnDirty)

		res = c.ClassifySQL("SET sql_mode = '', @x = SLEEP(10)", opts)
		require.Equal(t, ShadowClassPinSession, res.Class)
		require.Equal(t, PinReasonUserVarAssign, res.PinReason)
		require.True(t, res.PinRecoverableAtTxn)

		// SET autocommit = 1 inside an active txn implicitly commits it.
		res = c.ClassifySQL("SET autocommit = 1", ClassifyOptions{InExplicitTxn: true, AllowExplicitTxn: true})
		require.Equal(t, ShadowClassStateSync, res.Class)
		require.True(t, res.EndsTxn)

		// DO SLEEP(1) uses SkipReasonSideEffectFunc.
		res = c.ClassifySQL("DO SLEEP(1)", opts)
		require.Equal(t, ShadowClassExclude, res.Class)
		require.Equal(t, SkipReasonSideEffectFunc, res.SkipReason)

		for _, sql := range []string{
			"SET @x = UUID()",
			"SET @x = CONNECTION_ID()",
			"SET @x = (SELECT COUNT(*) FROM information_schema.processlist)",
			"SET @x = NOW()",
		} {
			res = c.ClassifySQL(sql, opts)
			require.Equal(t, ShadowClassPinSession, res.Class, "sql=%s", sql)
			require.Equal(t, PinReasonUserVarAssign, res.PinReason, "sql=%s", sql)
			require.True(t, res.PinRecoverableAtTxn, "sql=%s", sql)
		}

		res = c.ClassifySQL("SET @x = 42", opts)
		require.Equal(t, ShadowClassStateSync, res.Class)
	})

	t.Run("sequence functions and tidb_current_tso", func(t *testing.T) {
		for _, sql := range []string{
			"SELECT NEXTVAL(s)",
			"SELECT NEXT VALUE FOR s",
			"SELECT SETVAL(s, 10)",
			"DO NEXTVAL(s)",
		} {
			res := c.ClassifySQL(sql, opts)
			require.Equal(t, ShadowClassExclude, res.Class, "sql=%s", sql)
			require.Equal(t, SkipReasonWrite, res.SkipReason, "sql=%s", sql)
			require.True(t, res.MarksTxnDirty, "sql=%s", sql)
		}
		for _, sql := range []string{
			"SELECT LASTVAL(s)",
			"SELECT TIDB_CURRENT_TSO()",
		} {
			res := c.ClassifySQL(sql, opts)
			require.Equal(t, ShadowClassExclude, res.Class, "sql=%s", sql)
			require.Equal(t, SkipReasonSideEffectFunc, res.SkipReason, "sql=%s", sql)
		}
	})

	t.Run("unqualified system table via CurrentDB", func(t *testing.T) {
		res := c.ClassifySQL("SELECT * FROM tables", ClassifyOptions{CurrentDB: "information_schema", AllowExplicitTxn: true})
		require.Equal(t, ShadowClassExclude, res.Class)
		require.Equal(t, SkipReasonSystemTable, res.SkipReason)

		res = c.ClassifySQL("SELECT * FROM tables", ClassifyOptions{CurrentDB: "appdb", AllowExplicitTxn: true})
		require.Equal(t, ShadowClassCompare, res.Class)
	})

	t.Run("state-mutating excluded statements pin", func(t *testing.T) {
		for _, sql := range []string{
			"USE db2; SELECT 1",
			"SET @a = 1; SELECT 1",
			"SET ROLE r1",
			"SET DEFAULT ROLE ALL TO u1",
			"SET RESOURCE GROUP rg1",
			"EXECUTE s1",
		} {
			res := c.ClassifySQL(sql, opts)
			require.Equal(t, ShadowClassPinSession, res.Class, "sql=%s", sql)
			require.Equal(t, PinReasonSessionState, res.PinReason, "sql=%s", sql)
			require.True(t, res.PinRecoverableAtTxn, "sql=%s", sql)
		}
	})

	t.Run("implicit commits and COMMIT/ROLLBACK AND CHAIN", func(t *testing.T) {
		for _, sql := range []string{
			"CREATE TABLE t2 (id INT)",
			"ALTER TABLE t ADD COLUMN c INT",
			"DROP TABLE t2",
			"GRANT SELECT ON db.t TO u1",
			"ANALYZE TABLE t",
		} {
			res := c.ClassifySQL(sql, ClassifyOptions{InExplicitTxn: true, AllowExplicitTxn: true})
			require.True(t, res.EndsTxn, "sql=%s", sql)
		}
		// CREATE/DROP TEMPORARY TABLE do not implicitly commit.
		require.False(t, c.ClassifySQL("CREATE TEMPORARY TABLE tmp (id INT)", ClassifyOptions{InExplicitTxn: true}).EndsTxn)
		require.False(t, c.ClassifySQL("DROP TEMPORARY TABLE tmp", ClassifyOptions{InExplicitTxn: true}).EndsTxn)

		// BEGIN inside an active txn implicitly commits the previous txn.
		beginInTxn := c.ClassifySQL("BEGIN", ClassifyOptions{InExplicitTxn: true})
		require.True(t, beginInTxn.StartsTxn)
		require.True(t, beginInTxn.EndsTxn)

		// COMMIT/ROLLBACK AND CHAIN both end and start a txn.
		commitChain := c.ClassifySQL("COMMIT AND CHAIN", opts)
		require.True(t, commitChain.EndsTxn)
		require.True(t, commitChain.StartsTxn)

		rbChain := c.ClassifySQL("ROLLBACK AND CHAIN", opts)
		require.True(t, rbChain.EndsTxn)
		require.True(t, rbChain.StartsTxn)
	})

	t.Run("AS OF TIMESTAMP is not a point-equality MaxTS skip candidate", func(t *testing.T) {
		res := c.ClassifySQL("SELECT * FROM t AS OF TIMESTAMP '2026-01-01 00:00:00' WHERE id = 1", opts)
		require.Equal(t, ShadowClassCompare, res.Class)
		require.False(t, res.IsSingleTablePointEq)
	})

	t.Run("NO_BACKSLASH_ESCAPES changes multi-statement parsing", func(t *testing.T) {
		sql := `SELECT 'a\'; DELETE FROM t; -- '`
		resDefault := c.ClassifySQL(sql, opts)
		require.Equal(t, ShadowClassCompare, resDefault.Class)

		resNoBackslash := c.ClassifySQL(sql, ClassifyOptions{SQLMode: pmysql.ModeNoBackslashEscapes, AllowExplicitTxn: true})
		require.Equal(t, ShadowClassExclude, resNoBackslash.Class)
		require.Equal(t, SkipReasonMultiStmt, resNoBackslash.SkipReason)
		require.True(t, resNoBackslash.MarksTxnDirty)
	})

	t.Run("pure SET GLOBAL excludes, mixed SET GLOBAL + SESSION pins for resync", func(t *testing.T) {
		pureGlobal := c.ClassifySQL("SET GLOBAL max_connections = 100", opts)
		require.Equal(t, ShadowClassExclude, pureGlobal.Class)
		require.Equal(t, SkipReasonWrite, pureGlobal.SkipReason)
		require.Equal(t, "set_global", pureGlobal.StmtKind)

		mixed := c.ClassifySQL("SET GLOBAL max_connections = 100, SESSION tidb_snapshot = '2026-01-01 00:00:00'", opts)
		require.Equal(t, ShadowClassPinSession, mixed.Class)
		require.True(t, mixed.PinRecoverableAtTxn)
		require.Equal(t, "set_mixed_global", mixed.StmtKind)

		mixedCommit := c.ClassifySQL("SET GLOBAL max_connections = 100, SESSION autocommit = 1", ClassifyOptions{InExplicitTxn: true, AllowExplicitTxn: true})
		require.Equal(t, ShadowClassPinSession, mixedCommit.Class)
		require.True(t, mixedCommit.PinRecoverableAtTxn)
		require.True(t, mixedCommit.EndsTxn)
	})
}
