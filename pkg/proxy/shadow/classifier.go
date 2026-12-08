// Copyright 2026 PingCAP, Inc.
// SPDX-License-Identifier: Apache-2.0

package shadow

import (
	"encoding/binary"
	"strings"
	"sync"

	"github.com/pingcap/tidb/pkg/parser"
	"github.com/pingcap/tidb/pkg/parser/ast"
	pmysql "github.com/pingcap/tidb/pkg/parser/mysql"
	"github.com/pingcap/tidb/pkg/parser/opcode"
	_ "github.com/pingcap/tidb/pkg/parser/test_driver"
	pnet "github.com/pingcap/tiproxy/pkg/proxy/net"
)

// StmtShadowClass classifies a client command or SQL statement for shadow-read handling.
type StmtShadowClass uint8

const (
	// ShadowClassExclude executes only on the primary backend (never shadowed).
	ShadowClassExclude StmtShadowClass = iota
	// ShadowClassCompare executes on primary, computes WireDigest, and asynchronously replays on shadow.
	ShadowClassCompare
	// ShadowClassStateSync mirrors session state changes to the shadow connection without result comparison.
	ShadowClassStateSync
	// ShadowClassPinSession pins/dirties the session until unlock, drop temp table, reset, or txn-boundary resync.
	ShadowClassPinSession
)

// Pin reason labels for ShadowClassPinSession.
const (
	PinReasonTempTable     = "temp_table"
	PinReasonLockTables    = "lock_tables"
	PinReasonAdvisoryLock  = "advisory_lock"
	PinReasonUserVarAssign = "user_var_assign"
)

// ClassifyOptions provides session context needed to classify a statement.
type ClassifyOptions struct {
	SQLMode          pmysql.SQLMode
	IncludeExplain   bool
	InExplicitTxn    bool
	TxnDirty         bool
	AllowExplicitTxn bool
}

// ClassifyResult describes the routing and state-tracking implications of a command or SQL statement.
type ClassifyResult struct {
	Class                StmtShadowClass
	SkipReason           string
	PinReason            string
	PinRecoverableAtTxn  bool
	MayUnpinSession      bool
	MarksTxnDirty        bool
	StartsTxn            bool
	EndsTxn              bool
	ResetsSession        bool
	HasCalcFoundRows     bool
	IsSingleTablePointEq bool
	StmtKind             string
}

// Classifier parses SQL using TiDB's real SQL parser (respecting connection sql_mode)
// and classifies statements according to the shadow-read routing matrix.
type Classifier struct {
	pool sync.Pool
}

func NewClassifier() *Classifier {
	return &Classifier{
		pool: sync.Pool{
			New: func() any {
				return parser.New()
			},
		},
	}
}

// ClassifyCommand classifies a MySQL client command packet (payload includes the command byte at [0]).
// For COM_STMT_EXECUTE, the caller should pass the previously classified prepared statement result
// via ClassifyPreparedExecute after checking command-level flags.
func (c *Classifier) ClassifyCommand(cmd pnet.Command, payload []byte, opts ClassifyOptions) ClassifyResult {
	switch cmd {
	case pnet.ComQuery:
		if len(payload) < 2 {
			return ClassifyResult{Class: ShadowClassExclude, SkipReason: SkipReasonEmpty, StmtKind: "empty"}
		}
		sql := pnet.ParseQueryPacket(payload[1:])
		return c.ClassifySQL(sql, opts)

	case pnet.ComInitDB:
		return ClassifyResult{Class: ShadowClassStateSync, StmtKind: "init_db"}

	case pnet.ComStmtPrepare:
		return ClassifyResult{Class: ShadowClassStateSync, StmtKind: "stmt_prepare"}

	case pnet.ComStmtClose:
		return ClassifyResult{Class: ShadowClassStateSync, StmtKind: "stmt_close"}

	case pnet.ComStmtReset:
		return ClassifyResult{Class: ShadowClassStateSync, StmtKind: "stmt_reset"}

	case pnet.ComResetConnection:
		return ClassifyResult{Class: ShadowClassStateSync, ResetsSession: true, StmtKind: "reset_connection"}

	case pnet.ComChangeUser:
		return ClassifyResult{Class: ShadowClassStateSync, ResetsSession: true, StmtKind: "change_user"}

	case pnet.ComStmtSendLongData:
		return ClassifyResult{Class: ShadowClassExclude, SkipReason: SkipReasonCursorOrLongData, StmtKind: "stmt_send_long_data"}

	case pnet.ComStmtFetch:
		return ClassifyResult{Class: ShadowClassExclude, SkipReason: SkipReasonCursorOrLongData, StmtKind: "stmt_fetch"}

	case pnet.ComStmtExecute:
		if len(payload) < 10 {
			return ClassifyResult{Class: ShadowClassExclude, SkipReason: SkipReasonParseError, StmtKind: "stmt_execute"}
		}
		// Flags byte is at offset 5 (1B cmd + 4B stmt_id). Bit 0 is CURSOR_TYPE_READ_ONLY.
		flags := payload[5]
		if flags&0x01 != 0 {
			return ClassifyResult{Class: ShadowClassExclude, SkipReason: SkipReasonCursorOrLongData, StmtKind: "stmt_execute"}
		}
		// Caller refines with ClassifyPreparedExecute using the prepared statement's SQL.
		return ClassifyResult{Class: ShadowClassCompare, StmtKind: "stmt_execute"}

	default:
		return ClassifyResult{Class: ShadowClassExclude, SkipReason: SkipReasonUnsupportedCmd, StmtKind: cmd.String()}
	}
}

// ClassifyPreparedExecute evaluates a COM_STMT_EXECUTE packet against its prepared SQL text
// and current session/transaction options.
func (c *Classifier) ClassifyPreparedExecute(payload []byte, preparedSQL string, opts ClassifyOptions) ClassifyResult {
	base := c.ClassifyCommand(pnet.ComStmtExecute, payload, opts)
	if base.Class == ShadowClassExclude {
		return base
	}
	if preparedSQL == "" {
		return ClassifyResult{Class: ShadowClassExclude, SkipReason: SkipReasonUnpreparedStmt, StmtKind: "stmt_execute"}
	}
	res := c.ClassifySQL(preparedSQL, opts)
	if res.StmtKind == "" {
		res.StmtKind = "stmt_execute"
	}
	return res
}

// ExtractExecuteStmtID extracts the 4-byte little-endian statement ID from a COM_STMT_EXECUTE,
// COM_STMT_CLOSE, COM_STMT_RESET, COM_STMT_SEND_LONG_DATA, or COM_STMT_FETCH packet.
func ExtractExecuteStmtID(payload []byte) (uint32, bool) {
	if len(payload) < 5 {
		return 0, false
	}
	return binary.LittleEndian.Uint32(payload[1:5]), true
}

// ClassifySQL parses sql with TiDB's parser (using opts.SQLMode) and classifies it
// into ShadowClassCompare, ShadowClassStateSync, ShadowClassExclude, or ShadowClassPinSession.
func (c *Classifier) ClassifySQL(sql string, opts ClassifyOptions) ClassifyResult {
	trimmed := strings.TrimSpace(sql)
	if trimmed == "" {
		return ClassifyResult{Class: ShadowClassExclude, SkipReason: SkipReasonEmpty, StmtKind: "empty"}
	}

	p := c.pool.Get().(*parser.Parser)
	p.SetSQLMode(opts.SQLMode)
	stmts, _, err := p.ParseSQL(sql)
	p.SetSQLMode(pmysql.ModeNone)
	c.pool.Put(p)

	if err != nil {
		return ClassifyResult{
			Class:         ShadowClassExclude,
			SkipReason:    SkipReasonParseError,
			MarksTxnDirty: opts.InExplicitTxn,
			StmtKind:      "parse_error",
		}
	}
	if len(stmts) == 0 {
		return ClassifyResult{Class: ShadowClassExclude, SkipReason: SkipReasonEmpty, StmtKind: "empty"}
	}
	if len(stmts) > 1 {
		return c.classifyMultiStmt(stmts, opts)
	}
	return c.classifySingleStmt(stmts[0], opts)
}

func (c *Classifier) classifyMultiStmt(stmts []ast.StmtNode, opts ClassifyOptions) ClassifyResult {
	res := ClassifyResult{
		Class:      ShadowClassExclude,
		SkipReason: SkipReasonMultiStmt,
		StmtKind:   "multi_stmt",
	}
	for _, stmt := range stmts {
		sub := c.classifySingleStmt(stmt, opts)
		if sub.MarksTxnDirty {
			res.MarksTxnDirty = true
		}
		if sub.StartsTxn {
			res.StartsTxn = true
		}
		if sub.EndsTxn {
			res.EndsTxn = true
		}
		if sub.Class == ShadowClassPinSession {
			res.Class = ShadowClassPinSession
			res.SkipReason = ""
			if res.PinReason == "" || !sub.PinRecoverableAtTxn {
				res.PinReason = sub.PinReason
				res.PinRecoverableAtTxn = sub.PinRecoverableAtTxn
			}
		}
	}
	return res
}

func (c *Classifier) classifySingleStmt(stmt ast.StmtNode, opts ClassifyOptions) ClassifyResult {
	switch s := stmt.(type) {
	case *ast.SelectStmt:
		return classifySelectOrSetOpr(s, s, opts)

	case *ast.SetOprStmt:
		return classifySelectOrSetOpr(s, nil, opts)

	case *ast.ExplainStmt:
		return classifyExplainStmt(s, opts)

	case *ast.ExplainForStmt:
		return ClassifyResult{Class: ShadowClassExclude, SkipReason: SkipReasonSystemTable, StmtKind: "explain_for"}

	case *ast.UseStmt:
		return ClassifyResult{Class: ShadowClassStateSync, StmtKind: "use"}

	case *ast.SetStmt:
		return classifySetStmt(s)

	case *ast.SetSessionStatesStmt:
		return ClassifyResult{Class: ShadowClassStateSync, StmtKind: "set_session_states"}

	case *ast.PrepareStmt:
		return ClassifyResult{Class: ShadowClassStateSync, StmtKind: "prepare"}

	case *ast.DeallocateStmt:
		return ClassifyResult{Class: ShadowClassStateSync, StmtKind: "deallocate"}

	case *ast.BeginStmt:
		return ClassifyResult{Class: ShadowClassStateSync, StartsTxn: true, StmtKind: "begin"}

	case *ast.CommitStmt:
		return ClassifyResult{Class: ShadowClassStateSync, EndsTxn: true, StmtKind: "commit"}

	case *ast.RollbackStmt:
		if s.SavepointName != "" {
			// ROLLBACK TO SAVEPOINT does not end the enclosing transaction.
			return ClassifyResult{Class: ShadowClassExclude, SkipReason: SkipReasonWrite, MarksTxnDirty: true, StmtKind: "rollback_savepoint"}
		}
		return ClassifyResult{Class: ShadowClassStateSync, EndsTxn: true, StmtKind: "rollback"}

	case *ast.CreateTableStmt:
		if s.TemporaryKeyword != ast.TemporaryNone {
			return ClassifyResult{
				Class:               ShadowClassPinSession,
				PinReason:           PinReasonTempTable,
				PinRecoverableAtTxn: false,
				MarksTxnDirty:       true,
				StmtKind:            "create_temp_table",
			}
		}
		return ClassifyResult{Class: ShadowClassExclude, SkipReason: SkipReasonWrite, MarksTxnDirty: true, StmtKind: "ddl"}

	case *ast.DropTableStmt:
		res := ClassifyResult{Class: ShadowClassExclude, SkipReason: SkipReasonWrite, MarksTxnDirty: true, StmtKind: "ddl"}
		if s.TemporaryKeyword != ast.TemporaryNone {
			res.MayUnpinSession = true
			res.StmtKind = "drop_temp_table"
		}
		return res

	case *ast.LockTablesStmt:
		return ClassifyResult{
			Class:               ShadowClassPinSession,
			PinReason:           PinReasonLockTables,
			PinRecoverableAtTxn: false,
			MarksTxnDirty:       true,
			StmtKind:            "lock_tables",
		}

	case *ast.UnlockTablesStmt:
		return ClassifyResult{
			Class:           ShadowClassExclude,
			SkipReason:      SkipReasonWrite,
			MayUnpinSession: true,
			StmtKind:        "unlock_tables",
		}

	case *ast.DoStmt:
		v := inspectNode(s)
		if v.hasAdvisoryLock {
			return ClassifyResult{
				Class:               ShadowClassPinSession,
				PinReason:           PinReasonAdvisoryLock,
				PinRecoverableAtTxn: false,
				MayUnpinSession:     v.hasReleaseLock,
				StmtKind:            "do",
			}
		}
		if v.hasUserVarAssign {
			return ClassifyResult{
				Class:               ShadowClassPinSession,
				PinReason:           PinReasonUserVarAssign,
				PinRecoverableAtTxn: true,
				StmtKind:            "do",
			}
		}
		return ClassifyResult{Class: ShadowClassExclude, SkipReason: SkipReasonUnsupportedCmd, StmtKind: "do"}

	case *ast.ShowStmt:
		return ClassifyResult{Class: ShadowClassExclude, SkipReason: SkipReasonSystemTable, StmtKind: "show"}

	case *ast.InsertStmt, *ast.UpdateStmt, *ast.DeleteStmt, *ast.LoadDataStmt, *ast.ImportIntoStmt:
		return ClassifyResult{Class: ShadowClassExclude, SkipReason: SkipReasonWrite, MarksTxnDirty: true, StmtKind: "dml"}

	case ast.DDLNode, *ast.AnalyzeTableStmt, *ast.GrantStmt, *ast.RevokeStmt,
		*ast.AdminStmt, *ast.FlushStmt, *ast.KillStmt, *ast.ShutdownStmt,
		*ast.AlterUserStmt, *ast.CreateUserStmt, *ast.DropUserStmt, *ast.RenameUserStmt,
		*ast.SetPwdStmt, *ast.SetRoleStmt, *ast.SetDefaultRoleStmt,
		*ast.CreateBindingStmt, *ast.DropBindingStmt, *ast.SavepointStmt, *ast.ReleaseSavepointStmt:
		return ClassifyResult{Class: ShadowClassExclude, SkipReason: SkipReasonWrite, MarksTxnDirty: true, StmtKind: "write_admin"}

	default:
		// Conservative fallback: exclude unknown statements and mark explicit txn dirty
		// so subsequent reads in the same transaction are not falsely compared.
		return ClassifyResult{
			Class:         ShadowClassExclude,
			SkipReason:    SkipReasonUnsupportedCmd,
			MarksTxnDirty: opts.InExplicitTxn,
			StmtKind:      "other",
		}
	}
}

func classifySelectOrSetOpr(root ast.Node, topSelect *ast.SelectStmt, opts ClassifyOptions) ClassifyResult {
	v := inspectNode(root)
	if v.hasLockRead {
		return ClassifyResult{
			Class:         ShadowClassExclude,
			SkipReason:    SkipReasonWrite,
			MarksTxnDirty: true,
			StmtKind:      "select_for_lock",
		}
	}
	if v.hasIntoFile {
		return ClassifyResult{
			Class:         ShadowClassExclude,
			SkipReason:    SkipReasonWrite,
			MarksTxnDirty: true,
			StmtKind:      "select_into_file",
		}
	}
	if v.hasAdvisoryLock {
		return ClassifyResult{
			Class:               ShadowClassPinSession,
			PinReason:           PinReasonAdvisoryLock,
			PinRecoverableAtTxn: false,
			MayUnpinSession:     v.hasReleaseLock,
			StmtKind:            "select",
		}
	}
	if v.hasIntoVar || v.hasUserVarAssign {
		return ClassifyResult{
			Class:               ShadowClassPinSession,
			PinReason:           PinReasonUserVarAssign,
			PinRecoverableAtTxn: true,
			StmtKind:            "select",
		}
	}
	if v.hasSystemTable {
		return ClassifyResult{
			Class:      ShadowClassExclude,
			SkipReason: SkipReasonSystemTable,
			StmtKind:   "select",
		}
	}
	if v.hasSideEffectFunc {
		return ClassifyResult{
			Class:      ShadowClassExclude,
			SkipReason: SkipReasonSideEffectFunc,
			StmtKind:   "select",
		}
	}

	if opts.InExplicitTxn {
		if opts.TxnDirty {
			return ClassifyResult{
				Class:      ShadowClassExclude,
				SkipReason: SkipReasonDirtyTxn,
				StmtKind:   "select",
			}
		}
		if !opts.AllowExplicitTxn {
			return ClassifyResult{
				Class:      ShadowClassExclude,
				SkipReason: SkipReasonExplicitTxn,
				StmtKind:   "select",
			}
		}
	}

	return ClassifyResult{
		Class:                ShadowClassCompare,
		HasCalcFoundRows:     v.hasCalcFoundRows,
		IsSingleTablePointEq: !opts.InExplicitTxn && topSelect != nil && isSingleTablePointEquality(topSelect),
		StmtKind:             "select",
	}
}

func classifyExplainStmt(s *ast.ExplainStmt, opts ClassifyOptions) ClassifyResult {
	// EXPLAIN <table> (SHOW COLUMNS synonym) has s.Stmt == *ast.ShowStmt.
	if s.Stmt == nil {
		return ClassifyResult{Class: ShadowClassExclude, SkipReason: SkipReasonSystemTable, StmtKind: "explain"}
	}
	if _, isShow := s.Stmt.(*ast.ShowStmt); isShow {
		return ClassifyResult{Class: ShadowClassExclude, SkipReason: SkipReasonSystemTable, StmtKind: "explain"}
	}
	// EXPLAIN ANALYZE executes its target statement!
	if s.Analyze {
		inner := classifyInnerReadOnly(s.Stmt, opts)
		if inner.MarksTxnDirty || inner.SkipReason == SkipReasonWrite {
			return ClassifyResult{
				Class:         ShadowClassExclude,
				SkipReason:    SkipReasonWrite,
				MarksTxnDirty: true,
				StmtKind:      "explain_analyze",
			}
		}
		if inner.Class == ShadowClassPinSession {
			inner.StmtKind = "explain_analyze"
			return inner
		}
		return ClassifyResult{Class: ShadowClassExclude, SkipReason: SkipReasonUnsupportedCmd, StmtKind: "explain_analyze"}
	}
	if !opts.IncludeExplain {
		return ClassifyResult{Class: ShadowClassExclude, SkipReason: SkipReasonUnsupportedCmd, StmtKind: "explain"}
	}
	inner := classifyInnerReadOnly(s.Stmt, opts)
	if inner.Class != ShadowClassCompare {
		return ClassifyResult{Class: ShadowClassExclude, SkipReason: SkipReasonUnsupportedCmd, StmtKind: "explain"}
	}
	return ClassifyResult{Class: ShadowClassCompare, StmtKind: "explain"}
}

func classifyInnerReadOnly(stmt ast.StmtNode, opts ClassifyOptions) ClassifyResult {
	switch inner := stmt.(type) {
	case *ast.SelectStmt:
		return classifySelectOrSetOpr(inner, inner, opts)
	case *ast.SetOprStmt:
		return classifySelectOrSetOpr(inner, nil, opts)
	default:
		return ClassifyResult{Class: ShadowClassExclude, SkipReason: SkipReasonWrite, MarksTxnDirty: true}
	}
}

func classifySetStmt(s *ast.SetStmt) ClassifyResult {
	for _, v := range s.Variables {
		if v.IsGlobal {
			return ClassifyResult{Class: ShadowClassExclude, SkipReason: SkipReasonWrite, StmtKind: "set_global"}
		}
		if v.Value != nil {
			insp := inspectNode(v.Value)
			if insp.hasAdvisoryLock {
				return ClassifyResult{
					Class:               ShadowClassPinSession,
					PinReason:           PinReasonAdvisoryLock,
					PinRecoverableAtTxn: false,
					MayUnpinSession:     insp.hasReleaseLock,
					StmtKind:            "set",
				}
			}
		}
	}
	return ClassifyResult{Class: ShadowClassStateSync, StmtKind: "set"}
}

type astInspector struct {
	hasLockRead       bool
	hasIntoFile       bool
	hasIntoVar        bool
	hasAdvisoryLock   bool
	hasReleaseLock    bool
	hasUserVarAssign  bool
	hasSystemTable    bool
	hasSideEffectFunc bool
	hasCalcFoundRows  bool
}

func inspectNode(root ast.Node) *astInspector {
	v := &astInspector{}
	root.Accept(v)
	return v
}

func (v *astInspector) Enter(in ast.Node) (ast.Node, bool) {
	switch n := in.(type) {
	case *ast.SelectStmt:
		if n.LockInfo != nil && n.LockInfo.LockType != ast.SelectLockNone {
			v.hasLockRead = true
		}
		if n.SelectIntoOpt != nil {
			if n.SelectIntoOpt.Tp == ast.SelectIntoVars {
				v.hasIntoVar = true
			} else {
				v.hasIntoFile = true
			}
		}
		if n.SelectStmtOpts != nil && n.SelectStmtOpts.CalcFoundRows {
			v.hasCalcFoundRows = true
		}

	case *ast.TableName:
		schema := strings.ToLower(n.Schema.L)
		if schema == "information_schema" || schema == "metrics_schema" || schema == "performance_schema" {
			v.hasSystemTable = true
		}

	case *ast.FuncCallExpr:
		name := strings.ToLower(n.FnName.L)
		switch name {
		case "get_lock":
			v.hasAdvisoryLock = true
		case "release_lock", "release_all_locks":
			v.hasAdvisoryLock = true
			v.hasReleaseLock = true
		case "last_insert_id", "found_rows", "row_count", "connection_id",
			"tidb_is_ddl_owner", "tidb_version", "tidb_decode_plan", "tidb_decode_binary_plan",
			"tidb_decode_key", "tidb_parse_tso", "tidb_bounded_staleness", "tidb_mvcc_info",
			"tidb_row_checksum", "current_resource_group", "benchmark", "sleep",
			"is_free_lock", "is_used_lock", "tidb_shard":
			v.hasSideEffectFunc = true
		}

	case *ast.VariableExpr:
		if !n.IsSystem {
			if n.Value != nil {
				v.hasUserVarAssign = true
			}
		} else {
			name := strings.ToLower(n.Name)
			if strings.HasPrefix(name, "tidb_") ||
				name == "warning_count" ||
				name == "error_count" ||
				name == "last_plan_from_cache" ||
				name == "last_plan_from_binding" ||
				name == "last_insert_id" ||
				name == "identity" ||
				name == "pseudo_thread_id" ||
				name == "hostname" ||
				name == "port" ||
				name == "server_id" {
				v.hasSideEffectFunc = true
			}
		}
	}
	return in, false
}

func (v *astInspector) Leave(in ast.Node) (ast.Node, bool) {
	return in, true
}

// isSingleTablePointEquality reports whether sel has the AST shape of a single-table
// equality lookup (`SELECT ... FROM t WHERE col = literal/? [AND col = literal/?]`)
// without joins, subqueries, GROUP BY, HAVING, DISTINCT, or aggregates.
// Used together with empirical MaxTS observation in Phase 1 to skip redundant
// `SELECT @@tidb_last_query_info` round trips on autocommit PK/UK point gets.
func isSingleTablePointEquality(sel *ast.SelectStmt) bool {
	if sel == nil || sel.From == nil || sel.From.TableRefs == nil || sel.Where == nil {
		return false
	}
	if sel.With != nil || sel.Distinct || sel.GroupBy != nil || sel.Having != nil || len(sel.WindowSpecs) > 0 {
		return false
	}
	// Must be a single plain table (no joins, no derived tables).
	join := sel.From.TableRefs
	if join.Right != nil {
		return false
	}
	ts, ok := join.Left.(*ast.TableSource)
	if !ok {
		return false
	}
	if _, ok := ts.Source.(*ast.TableName); !ok {
		return false
	}
	// Reject subqueries and aggregates anywhere in the select.
	subCheck := &pointEqBlocker{}
	sel.Accept(subCheck)
	if subCheck.blocked {
		return false
	}
	return isConjunctionOfColumnEqualities(sel.Where)
}

type pointEqBlocker struct {
	blocked bool
}

func (b *pointEqBlocker) Enter(in ast.Node) (ast.Node, bool) {
	switch in.(type) {
	case *ast.SubqueryExpr, *ast.ExistsSubqueryExpr, *ast.AggregateFuncExpr, *ast.WindowFuncExpr:
		b.blocked = true
		return in, true
	}
	return in, false
}

func (b *pointEqBlocker) Leave(in ast.Node) (ast.Node, bool) {
	return in, true
}

func isConjunctionOfColumnEqualities(expr ast.ExprNode) bool {
	switch e := expr.(type) {
	case *ast.ParenthesesExpr:
		return isConjunctionOfColumnEqualities(e.Expr)
	case *ast.BinaryOperationExpr:
		switch e.Op {
		case opcode.LogicAnd:
			return isConjunctionOfColumnEqualities(e.L) && isConjunctionOfColumnEqualities(e.R)
		case opcode.EQ:
			return (isColumnRef(e.L) && isConstOrParam(e.R)) || (isColumnRef(e.R) && isConstOrParam(e.L))
		}
	}
	return false
}

func isColumnRef(expr ast.ExprNode) bool {
	if p, ok := expr.(*ast.ParenthesesExpr); ok {
		return isColumnRef(p.Expr)
	}
	_, ok := expr.(*ast.ColumnNameExpr)
	return ok
}

func isConstOrParam(expr ast.ExprNode) bool {
	switch e := expr.(type) {
	case *ast.ParenthesesExpr:
		return isConstOrParam(e.Expr)
	case *ast.UnaryOperationExpr:
		if e.Op == opcode.Minus || e.Op == opcode.Plus {
			return isConstOrParam(e.V)
		}
		return false
	case ast.ParamMarkerExpr, ast.ValueExpr:
		return true
	default:
		return false
	}
}
