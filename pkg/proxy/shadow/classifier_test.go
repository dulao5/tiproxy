// Copyright 2026 PingCAP, Inc.
// SPDX-License-Identifier: Apache-2.0

package shadow

import (
	"encoding/binary"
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

		// COM_STMT_EXECUTE without cursor flag -> delegates to prepared SQL.
		execPkt := make([]byte, 10)
		execPkt[0] = pnet.ComStmtExecute.Byte()
		binary.LittleEndian.PutUint32(execPkt[1:5], 7)
		execPkt[5] = 0x00
		id, ok := ExtractExecuteStmtID(execPkt)
		require.True(t, ok)
		require.Equal(t, uint32(7), id)
		execRes := c.ClassifyPreparedExecute(execPkt, "SELECT a FROM t WHERE id = ?", defaultOpts)
		require.Equal(t, ShadowClassCompare, execRes.Class)
		require.True(t, execRes.IsSingleTablePointEq)

		// COM_STMT_EXECUTE with CURSOR_TYPE_READ_ONLY (0x01) -> excluded.
		execPkt[5] = 0x01
		execRes = c.ClassifyPreparedExecute(execPkt, "SELECT a FROM t WHERE id = ?", defaultOpts)
		require.Equal(t, ShadowClassExclude, execRes.Class)
		require.Equal(t, SkipReasonCursorOrLongData, execRes.SkipReason)
	})
}
