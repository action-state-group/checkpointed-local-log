package mysql

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/action-state-group/checkpointed-local-log/go/cll"
	"github.com/action-state-group/checkpointed-local-log/go/internal/sqltx/sqltxtest"
	mysqldriver "github.com/go-sql-driver/mysql"
	"github.com/stretchr/testify/require"
)

func TestTransactions(t *testing.T) {
	dsn, terminate := startMySQL(t)
	t.Cleanup(terminate)
	require.NoError(t, Init(t.Context(), dsn, "default"))
	db, err := sql.Open("mysql", dsn)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	sqltxtest.Run(t, sqltxtest.Fixture{
		Init:            func(logID string) error { return Init(t.Context(), dsn, logID) },
		Open:            func(logID string) (sqltxtest.Store, error) { return Open(t.Context(), dsn, logID) },
		OpenUnvalidated: func(logID string) (sqltxtest.Store, error) { return OpenUnvalidated(t.Context(), dsn, logID) },
		DB:              db,
	})

	// Begin's deadline ends the wait for the row lock, and the store recovers.
	blocked, err := Open(t.Context(), dsn, "default")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, blocked.Close()) })
	holder, err := db.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	_, err = holder.ExecContext(t.Context(), "SELECT 1 FROM cll_meta WHERE log_id='default' FOR UPDATE")
	require.NoError(t, err)
	deadline, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	start := time.Now()
	_, err = blocked.Begin(deadline)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.NotErrorIs(t, err, context.Canceled)
	require.Less(t, time.Since(start), 10*time.Second)
	require.NoError(t, holder.Rollback())
	recovered, err := blocked.Begin(t.Context())
	require.NoError(t, err)
	require.NoError(t, recovered.Rollback())

	// Another case of a witness ID is another witness; that is not damage.
	require.NoError(t, Init(t.Context(), dsn, "collation"))
	witnesses, err := Open(t.Context(), dsn, "collation")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, witnesses.Close()) })
	node := bytes.Repeat([]byte{'0'}, cll.EntryBytes)
	witness := cll.WitnessState{WitnessID: "primary", CheckpointSize: 1, Checkpoint: []byte("c"), NextAttemptAt: time.Now()}
	require.NoError(t, witnesses.CommitCLL(t.Context(), 0, nil, cll.State{Size: 1, IndexedSeq: 1, Nodes: [][]byte{node},
		Checkpoint: &cll.CheckpointState{Bytes: []byte("c"), Size: 1, IndexedSeq: 1, Peaks: [][]byte{node}},
		Witnesses:  []cll.WitnessState{witness}}))
	witness.WitnessID, witness.Attempts = "PRIMARY", 1
	require.ErrorIs(t, witnesses.CommitWitness(t.Context(), 0, witness), cll.ErrContention)
	// JSON that names the other case is damage for the row's own witness.
	_, err = db.ExecContext(t.Context(), "UPDATE cll_witnesses SET witness=REPLACE(CAST(witness AS CHAR),'\"primary\"','\"PRIMARY\"') WHERE log_id='collation'")
	require.NoError(t, err)
	require.ErrorIs(t, witnesses.CommitWitness(t.Context(), 0, witness), cll.ErrContention)
	witness.WitnessID = "primary"
	require.ErrorIs(t, witnesses.CommitWitness(t.Context(), 0, witness), cll.ErrCorrupt)

	// A DSN that turns autocommit off must not hide an ended transaction.
	store, err := Open(t.Context(), dsn+"?autocommit=0&completion_type=%27CHAIN%27", "default")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, store.Close()) })
	tx, err := store.Begin(t.Context())
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, tx.Rollback()) })

	// The log's row is locked before any operation.
	var ignored int
	err = db.QueryRowContext(t.Context(), "SELECT 1 FROM cll_meta WHERE log_id='default' FOR UPDATE NOWAIT").Scan(&ignored)
	var mysqlErr *mysqldriver.MySQLError
	require.True(t, errors.As(err, &mysqlErr), "%v", err)
	require.Equal(t, uint16(3572), mysqlErr.Number)

	// READ COMMITTED: a row committed meanwhile is visible.
	seen := func() (n int) {
		require.NoError(t, tx.Handle().QueryRowContext(t.Context(), "SELECT COUNT(*) FROM caller_rows WHERE log_id='isolation'").Scan(&n))
		return n
	}
	require.Zero(t, seen())
	_, err = db.ExecContext(t.Context(), "INSERT INTO caller_rows VALUES('isolation',1)")
	require.NoError(t, err)
	require.Equal(t, 1, seen())

	// The liveness probe leaves the application's savepoints alone.
	_, err = tx.Handle().ExecContext(t.Context(), "SAVEPOINT cll_probe")
	require.NoError(t, err)
	_, err = tx.Handle().ExecContext(t.Context(), "INSERT INTO caller_rows VALUES('savepoint',1)")
	require.NoError(t, err)
	_, err = tx.Append(t.Context(), cll.AppendInput{Value: bytes.Repeat([]byte{7}, cll.EntryBytes), AppendedAt: time.Now()})
	require.NoError(t, err)
	_, err = tx.Handle().ExecContext(t.Context(), "ROLLBACK TO SAVEPOINT cll_probe")
	require.NoError(t, err)

	_, err = tx.Handle().ExecContext(t.Context(), "ROLLBACK")
	require.NoError(t, err)
	require.ErrorIs(t, tx.Commit(), cll.ErrContention)
}
