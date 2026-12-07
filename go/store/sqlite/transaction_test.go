package sqlite

import (
	"bytes"
	"database/sql"
	"path/filepath"
	"testing"
	"time"

	"github.com/action-state-group/checkpointed-local-log/go/cll"
	"github.com/action-state-group/checkpointed-local-log/go/internal/sqltx/sqltxtest"
	"github.com/stretchr/testify/require"
)

func TestTransactions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cll.sqlite")
	require.NoError(t, Init(path, "default"))
	db, err := sql.Open("sqlite", path+"?_busy_timeout=5000")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	sqltxtest.Run(t, sqltxtest.Fixture{
		Init:            func(logID string) error { return Init(path, logID) },
		Open:            func(logID string) (sqltxtest.Store, error) { return Open(path, logID) },
		OpenUnvalidated: func(logID string) (sqltxtest.Store, error) { return OpenUnvalidated(path, logID) },
		DB:              db,
	})
}

func TestTransactionHoldsTheWriteLockAndReadersContinue(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cll.sqlite")
	require.NoError(t, Init(path, "default"))
	handles := make([]*Store, 3)
	for i := range handles {
		store, err := Open(path, "default")
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, store.Close()) })
		handles[i] = store
	}
	holder, writer, reader := handles[0], handles[1], handles[2]
	tx, err := holder.Begin(t.Context())
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, tx.Rollback()) })

	var synchronous int
	require.NoError(t, tx.Handle().QueryRowContext(t.Context(), "PRAGMA synchronous").Scan(&synchronous))
	require.Equal(t, 2, synchronous)

	other, err := sql.Open("sqlite", path+"?_busy_timeout=0")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, other.Close()) })
	_, err = other.ExecContext(t.Context(), "BEGIN IMMEDIATE")
	require.ErrorIs(t, classify(err), cll.ErrContention, "the lock is held before any operation")

	appended := make(chan error, 1)
	go func() {
		_, err := writer.Append(t.Context(), cll.AppendInput{Value: bytes.Repeat([]byte{1}, cll.EntryBytes), AppendedAt: time.Now()})
		appended <- err
	}()
	time.Sleep(200 * time.Millisecond) // let the writer start waiting
	start := time.Now()
	count, err := reader.EntryCount(t.Context())
	require.NoError(t, err)
	require.Zero(t, count)
	require.Less(t, time.Since(start), 2*time.Second, "a waiting writer must not stop readers")
	require.NoError(t, tx.Rollback())
	require.NoError(t, <-appended)
}

func TestTransactionContention(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cll.sqlite")
	require.NoError(t, Init(path, "default"))
	store, err := Open(path, "default")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, store.Close()) })
	holder, err := sql.Open("sqlite", path)
	require.NoError(t, err)
	holder.SetMaxOpenConns(1)
	t.Cleanup(func() { require.NoError(t, holder.Close()) })
	_, err = holder.ExecContext(t.Context(), "BEGIN IMMEDIATE")
	require.NoError(t, err)
	_, err = store.Begin(t.Context())
	require.ErrorIs(t, err, cll.ErrContention)
	_, err = holder.ExecContext(t.Context(), "ROLLBACK")
	require.NoError(t, err)
	tx, err := store.Begin(t.Context())
	require.NoError(t, err)
	require.NoError(t, tx.Rollback())
}
