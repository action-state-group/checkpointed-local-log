// SPDX-License-Identifier: Apache-2.0

package postgres

import (
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/action-state-group/checkpointed-local-log/go/cll"
	"github.com/action-state-group/checkpointed-local-log/go/internal/storetest"
	"github.com/action-state-group/checkpointed-local-log/go/mmr"
	"github.com/stretchr/testify/require"
)

// TestSQLLockIsolationAndReadOrder pins PostgreSQL's lock clauses (FOR UPDATE),
// transaction isolation levels, lock_timeout, and exact read/write statement
// ordering on both untouched main and the refactored store.
func TestSQLLockIsolationAndReadOrder(t *testing.T) {
	ctx := t.Context()
	dsn := startPostgres(t)

	parsed, err := url.Parse(dsn)
	require.NoError(t, err)
	tap := storetest.StartPostgresTap(t, parsed.Host)
	tapURL := *parsed
	tapURL.Host = tap.Addr
	tapDSN := tapURL.String()

	logID := "pin-pg-wire"
	require.NoError(t, Init(ctx, dsn, logID))
	store, err := Open(ctx, tapDSN, logID)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, store.Close()) })

	at := time.Date(2026, 9, 1, 12, 0, 0, 0, time.UTC)
	normTx := func(stmts []string) []string {
		out := make([]string, len(stmts))
		for i, s := range stmts {
			low := strings.ToLower(s)
			if strings.HasPrefix(low, "begin") || low == "commit" || low == "rollback" {
				out[i] = low
			} else {
				out[i] = s
			}
		}
		return out
	}

	// LoadCLL runs in a READ ONLY REPEATABLE READ transaction reading
	// cll_meta (without FOR UPDATE), then cll_nodes, then cll_witnesses.
	tap.Reset()
	_, err = store.LoadCLL(ctx)
	require.NoError(t, err)
	require.Equal(t, []string{
		"begin isolation level repeatable read read only",
		"SELECT state FROM cll_meta WHERE log_id=$1",
		"SELECT position,node FROM cll_nodes WHERE log_id=$1 ORDER BY position",
		"SELECT witness_id,checkpoint_size,attempts,witness FROM cll_witnesses WHERE log_id=$1 ORDER BY checkpoint_size,witness_id",
		"commit",
	}, normTx(tap.Statements()))

	// Append runs at READ COMMITTED, sets lock_timeout, locks cll_meta FOR UPDATE,
	// checks existing value, reads MAX(seq), and inserts.
	tap.Reset()
	_, err = store.Append(ctx, cll.AppendInput{Value: storetest.Value(1), AppendedAt: at})
	require.NoError(t, err)
	require.Equal(t, []string{
		"begin isolation level read committed",
		"SELECT set_config('lock_timeout','50s',true) WHERE current_setting('lock_timeout')='0'",
		"SELECT 1 FROM cll_meta WHERE log_id=$1 FOR UPDATE",
		"SELECT seq,value,appended_at FROM cll_entries WHERE log_id=$1 AND value=$2",
		"SELECT MAX(seq) FROM cll_entries WHERE log_id=$1",
		"INSERT INTO cll_entries(log_id,seq,value,appended_at) VALUES($1,$2,$3,$4)",
		"commit",
	}, normTx(tap.Statements()))

	// Idempotent Append locks cll_meta FOR UPDATE, finds the entry, and commits without MAX(seq) or INSERT.
	tap.Reset()
	_, err = store.Append(ctx, cll.AppendInput{Value: storetest.Value(1), AppendedAt: at})
	require.NoError(t, err)
	require.Equal(t, []string{
		"begin isolation level read committed",
		"SELECT set_config('lock_timeout','50s',true) WHERE current_setting('lock_timeout')='0'",
		"SELECT 1 FROM cll_meta WHERE log_id=$1 FOR UPDATE",
		"SELECT seq,value,appended_at FROM cll_entries WHERE log_id=$1 AND value=$2",
		"commit",
	}, normTx(tap.Statements()))

	// CommitCLL runs at READ COMMITTED, locks cll_meta FOR UPDATE, then reads
	// cll_meta, cll_nodes, cll_witnesses, and seq=1 entry in order before writing.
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
		"begin isolation level read committed",
		"SELECT set_config('lock_timeout','50s',true) WHERE current_setting('lock_timeout')='0'",
		"SELECT 1 FROM cll_meta WHERE log_id=$1 FOR UPDATE",
		"SELECT state FROM cll_meta WHERE log_id=$1",
		"SELECT position,node FROM cll_nodes WHERE log_id=$1 ORDER BY position",
		"SELECT witness_id,checkpoint_size,attempts,witness FROM cll_witnesses WHERE log_id=$1 ORDER BY checkpoint_size,witness_id",
		"SELECT value FROM cll_entries WHERE log_id=$1 AND seq=1",
		"UPDATE cll_meta SET state=$1 WHERE log_id=$2",
		"INSERT INTO cll_nodes(log_id,position,node) VALUES($1,$2,$3)",
		"INSERT INTO cll_witnesses(log_id,witness_id,checkpoint_size,attempts,witness) VALUES($1,$2,$3,$4,$5)",
		"commit",
	}, normTx(tap.Statements()))

	// CommitWitness on PostgreSQL also runs at READ COMMITTED and locks cll_meta FOR UPDATE.
	gotW, err := store.GetWitness(ctx, "primary", 1)
	require.NoError(t, err)
	gotW.Attempts = 1
	tap.Reset()
	require.NoError(t, store.CommitWitness(ctx, 0, gotW))
	require.Equal(t, []string{
		"begin isolation level read committed",
		"SELECT set_config('lock_timeout','50s',true) WHERE current_setting('lock_timeout')='0'",
		"SELECT 1 FROM cll_meta WHERE log_id=$1 FOR UPDATE",
		"SELECT witness_id,checkpoint_size,attempts,witness FROM cll_witnesses WHERE log_id=$1 AND witness_id=$2 AND checkpoint_size=$3",
		"UPDATE cll_witnesses SET attempts=$1,witness=$2 WHERE log_id=$3 AND witness_id=$4 AND checkpoint_size=$5 AND attempts=$6",
		"commit",
	}, normTx(tap.Statements()))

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
		"SELECT seq,value,appended_at FROM cll_entries WHERE log_id=$1 AND value=$2",
		"SELECT seq,value,appended_at FROM cll_entries WHERE log_id=$1 AND seq>$2 ORDER BY seq LIMIT $3",
		"SELECT MAX(seq) FROM cll_entries WHERE log_id=$1",
		"SELECT attempts,witness FROM cll_witnesses WHERE log_id=$1 AND witness_id=$2 AND checkpoint_size=$3",
		"SELECT witness_id,checkpoint_size,attempts,witness FROM cll_witnesses WHERE log_id=$1 ORDER BY checkpoint_size,witness_id",
		"SELECT witness_id,checkpoint_size,attempts,witness FROM cll_witnesses WHERE log_id=$1 AND witness_id=$2 ORDER BY checkpoint_size",
	}, normTx(tap.Statements()))

	// Begin opens at READ COMMITTED, sets lock_timeout, and locks cll_meta FOR UPDATE.
	tap.Reset()
	tx, err := store.Begin(ctx)
	require.NoError(t, err)
	require.Equal(t, []string{
		"begin isolation level read committed",
		"SELECT set_config('lock_timeout','50s',true) WHERE current_setting('lock_timeout')='0'",
		"SELECT 1 FROM cll_meta WHERE log_id=$1 FOR UPDATE",
	}, normTx(tap.Statements()))
	tap.Reset()
	require.NoError(t, tx.Commit())
	require.Equal(t, []string{"commit"}, normTx(tap.Statements()))

	// Live behavioral check on a REPEATABLE READ pool default: Begin and Append
	// still run at READ COMMITTED and block on cll_meta FOR UPDATE without 40001.
	rrDSN := dsn + "&default_transaction_isolation=repeatable%20read"
	rrStore, err := Open(ctx, rrDSN, logID)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, rrStore.Close()) })

	rrTx, err := rrStore.Begin(ctx)
	require.NoError(t, err)
	var iso string
	require.NoError(t, rrTx.Handle().QueryRowContext(ctx, "SHOW transaction_isolation").Scan(&iso))
	require.Equal(t, "read committed", iso)
	require.NoError(t, rrTx.Rollback())

	db := connect(t, dsn)
	holdTx, err := db.BeginTx(ctx, nil)
	require.NoError(t, err)
	defer func() { _ = holdTx.Rollback() }()
	var holderPID int
	require.NoError(t, holdTx.QueryRowContext(ctx, "SELECT pg_backend_pid()").Scan(&holderPID))
	var one int
	require.NoError(t, holdTx.QueryRowContext(ctx, "SELECT 1 FROM cll_meta WHERE log_id=$1 FOR UPDATE", logID).Scan(&one))

	// LoadCLL does not block on the cll_meta write lock.
	_, err = rrStore.LoadCLL(ctx)
	require.NoError(t, err)

	appendDone := make(chan error, 1)
	go func() {
		_, err := rrStore.Append(ctx, cll.AppendInput{Value: storetest.Value(2), AppendedAt: at})
		appendDone <- err
	}()
	require.Eventually(t, func() bool {
		var blocked bool
		err := db.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE $1=ANY(pg_blocking_pids(pid)))", holderPID).Scan(&blocked)
		return err == nil && blocked
	}, 10*time.Second, 20*time.Millisecond)
	_, err = holdTx.ExecContext(ctx, "UPDATE cll_meta SET state=state WHERE log_id=$1", logID)
	require.NoError(t, err)
	require.NoError(t, holdTx.Commit())
	require.NoError(t, <-appendDone)
}
