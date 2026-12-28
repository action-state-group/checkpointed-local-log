// SPDX-License-Identifier: Apache-2.0

package mysql

import (
	"database/sql"
	"strings"
	"testing"
	"time"

	"github.com/action-state-group/checkpointed-local-log/go/cll"
	"github.com/action-state-group/checkpointed-local-log/go/internal/storetest"
	"github.com/action-state-group/checkpointed-local-log/go/mmr"
	mysqldriver "github.com/go-sql-driver/mysql"
	"github.com/stretchr/testify/require"
)

// TestSQLLockIsolationAndReadOrder pins MySQL's lock clauses (FOR UPDATE),
// transaction isolation levels, and exact read/write statement ordering on both
// untouched main and the refactored store.
func TestSQLLockIsolationAndReadOrder(t *testing.T) {
	ctx := t.Context()
	dsn, terminate := startMySQL(t)
	t.Cleanup(terminate)

	cfg, err := mysqldriver.ParseDSN(dsn)
	require.NoError(t, err)
	tap := storetest.StartMySQLTap(t, cfg.Addr)
	tapCfg := *cfg
	tapCfg.Addr = tap.Addr
	tapDSN := tapCfg.FormatDSN()

	logID := "pin-mysql-wire"
	require.NoError(t, Init(ctx, dsn, logID))
	store, err := Open(ctx, tapDSN, logID)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, store.Close()) })

	at := time.Date(2026, 9, 1, 12, 0, 0, 0, time.UTC)

	// LoadCLL runs in a READ ONLY REPEATABLE READ transaction reading
	// cll_meta (without FOR UPDATE), then cll_nodes, then cll_witnesses.
	tap.Reset()
	_, err = store.LoadCLL(ctx)
	require.NoError(t, err)
	require.Equal(t, []string{
		"SET TRANSACTION ISOLATION LEVEL REPEATABLE READ",
		"START TRANSACTION READ ONLY",
		"SELECT state FROM cll_meta WHERE log_id=?",
		"SELECT position,node FROM cll_nodes WHERE log_id=? ORDER BY position",
		"SELECT witness_id,checkpoint_size,attempts,witness FROM cll_witnesses WHERE log_id=? ORDER BY checkpoint_size,witness_id",
		"COMMIT",
	}, tap.Statements())

	// Append locks cll_meta FOR UPDATE before checking existing value, reading MAX(seq), and inserting.
	tap.Reset()
	_, err = store.Append(ctx, cll.AppendInput{Value: storetest.Value(1), AppendedAt: at})
	require.NoError(t, err)
	require.Equal(t, []string{
		"START TRANSACTION",
		"SELECT state FROM cll_meta WHERE log_id=? FOR UPDATE",
		"SELECT seq,value,appended_at FROM cll_entries WHERE log_id=? AND value=?",
		"SELECT MAX(seq) FROM cll_entries WHERE log_id=?",
		"INSERT INTO cll_entries(log_id,seq,value,appended_at) VALUES(?,?,?,?)",
		"COMMIT",
	}, tap.Statements())

	// Idempotent Append locks cll_meta FOR UPDATE, finds the entry, and commits without MAX(seq) or INSERT.
	tap.Reset()
	_, err = store.Append(ctx, cll.AppendInput{Value: storetest.Value(1), AppendedAt: at})
	require.NoError(t, err)
	require.Equal(t, []string{
		"START TRANSACTION",
		"SELECT state FROM cll_meta WHERE log_id=? FOR UPDATE",
		"SELECT seq,value,appended_at FROM cll_entries WHERE log_id=? AND value=?",
		"COMMIT",
	}, tap.Statements())

	// CommitCLL locks cll_meta FOR UPDATE, reads cll_nodes, cll_witnesses, and seq=1 entry in order before writing.
	tree, err := mmr.NewWithLeafFormat(nil, mmr.LeafFormatMMR01)
	require.NoError(t, err)
	_, err = tree.Append(storetest.Value(1))
	require.NoError(t, err)
	peaks, err := tree.PeakHashesAt(tree.Size())
	require.NoError(t, err)
	w := cll.WitnessState{WitnessID: "primary", CheckpointSize: 1, Checkpoint: []byte("cp-1"), NextAttemptAt: at}
	tap.Reset()
	require.NoError(t, store.CommitCLL(ctx, 0, nil, cll.State{
		Size: 1, IndexedSeq: 1, Nodes: tree.Nodes(),
		Checkpoint: &cll.CheckpointState{Bytes: []byte("cp-1"), Size: 1, IndexedSeq: 1, Peaks: peaks},
		Witnesses:  []cll.WitnessState{w},
	}))
	require.Equal(t, []string{
		"START TRANSACTION",
		"SELECT state FROM cll_meta WHERE log_id=? FOR UPDATE",
		"SELECT position,node FROM cll_nodes WHERE log_id=? ORDER BY position",
		"SELECT witness_id,checkpoint_size,attempts,witness FROM cll_witnesses WHERE log_id=? ORDER BY checkpoint_size,witness_id",
		"SELECT value FROM cll_entries WHERE log_id=? AND seq=1",
		"UPDATE cll_meta SET state=? WHERE log_id=?",
		"INSERT INTO cll_nodes(log_id,position,node) VALUES(?,?,?)",
		"INSERT INTO cll_witnesses(log_id,witness_id,checkpoint_size,attempts,witness) VALUES(?,?,?,?,?)",
		"COMMIT",
	}, tap.Statements())

	// CommitWitness on MySQL relies on witness CAS without locking cll_meta FOR UPDATE.
	gotW, err := store.GetWitness(ctx, "primary", 1)
	require.NoError(t, err)
	gotW.Attempts = 1
	tap.Reset()
	require.NoError(t, store.CommitWitness(ctx, 0, gotW))
	require.Equal(t, []string{
		"START TRANSACTION",
		"SELECT witness_id,checkpoint_size,attempts,witness FROM cll_witnesses WHERE log_id=? AND witness_id=? AND checkpoint_size=?",
		"UPDATE cll_witnesses SET attempts=?,witness=? WHERE log_id=? AND witness_id=? AND checkpoint_size=? AND attempts=?",
		"COMMIT",
	}, tap.Statements())

	// Direct read methods run without explicit transaction or FOR UPDATE.
	tap.Reset()
	_, err = store.GetEntry(ctx, storetest.Value(1))
	require.NoError(t, err)
	_, err = store.ScanEntries(ctx, 0, 5)
	require.NoError(t, err)
	_, err = store.EntryCount(ctx)
	require.NoError(t, err)
	_, err = store.GetWitness(ctx, "primary", 1)
	require.NoError(t, err)
	_, err = store.PendingWitnesses(ctx, at.Add(time.Hour), 5)
	require.NoError(t, err)
	_, err = store.PendingWitnessesFor(ctx, "primary", at.Add(time.Hour), 5)
	require.NoError(t, err)
	require.Equal(t, []string{
		"SELECT seq,value,appended_at FROM cll_entries WHERE log_id=? AND value=?",
		"SELECT seq,value,appended_at FROM cll_entries WHERE log_id=? AND seq>? ORDER BY seq LIMIT ?",
		"SELECT MAX(seq) FROM cll_entries WHERE log_id=?",
		"SELECT witness_id,attempts,witness FROM cll_witnesses WHERE log_id=? AND witness_id=? AND checkpoint_size=?",
		"SELECT witness_id,checkpoint_size,attempts,witness FROM cll_witnesses WHERE log_id=? ORDER BY checkpoint_size,witness_id",
		"SELECT witness_id,checkpoint_size,attempts,witness FROM cll_witnesses WHERE log_id=? AND witness_id=? ORDER BY checkpoint_size",
	}, tap.Statements())

	// Begin sets READ COMMITTED, starts a transaction, and locks cll_meta FOR UPDATE.
	tap.Reset()
	tx, err := store.Begin(ctx)
	require.NoError(t, err)
	require.Equal(t, []string{
		"SET TRANSACTION ISOLATION LEVEL READ COMMITTED",
		"START TRANSACTION",
		"SELECT 1 FROM cll_meta WHERE log_id=? FOR UPDATE",
	}, tap.Statements())
	tap.Reset()
	require.NoError(t, tx.Commit())
	commitStmts := tap.Statements()
	require.Len(t, commitStmts, 3)
	require.True(t, strings.HasPrefix(commitStmts[0], "SAVEPOINT cll_probe_"))
	require.True(t, strings.HasPrefix(commitStmts[1], "RELEASE SAVEPOINT cll_probe_"))
	require.Equal(t, "COMMIT", commitStmts[2])

	// Live behavioral check: holding cll_meta FOR UPDATE blocks Append and Begin,
	// while LoadCLL reads a snapshot without blocking.
	db, err := sql.Open("mysql", dsn)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	adminCfg := *cfg
	adminCfg.User = "root"
	admin, err := sql.Open("mysql", adminCfg.FormatDSN())
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, admin.Close()) })

	holdTx, err := db.BeginTx(ctx, nil)
	require.NoError(t, err)
	defer func() { _ = holdTx.Rollback() }()
	var ignored []byte
	require.NoError(t, holdTx.QueryRowContext(ctx, "SELECT state FROM cll_meta WHERE log_id=? FOR UPDATE", logID).Scan(&ignored))

	// LoadCLL does not block on the cll_meta write lock.
	_, err = store.LoadCLL(ctx)
	require.NoError(t, err)

	appendDone := make(chan error, 1)
	go func() {
		_, err := store.Append(ctx, cll.AppendInput{Value: storetest.Value(2), AppendedAt: at})
		appendDone <- err
	}()
	require.Eventually(t, func() bool {
		var waits int
		err := admin.QueryRowContext(ctx, "SELECT COUNT(*) FROM performance_schema.data_lock_waits").Scan(&waits)
		return err == nil && waits > 0
	}, 10*time.Second, 20*time.Millisecond)
	require.NoError(t, holdTx.Rollback())
	require.NoError(t, <-appendDone)
}
