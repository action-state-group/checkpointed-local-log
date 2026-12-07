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
	require.Eventually(t, func() bool { // the writer holds the queue
		if writer.shared.mu.TryLock() {
			writer.shared.mu.Unlock()
			return false
		}
		return true
	}, 2*time.Second, time.Millisecond)
	start := time.Now()
	count, err := reader.EntryCount(t.Context())
	require.NoError(t, err)
	require.Zero(t, count)
	opened, err := OpenUnvalidated(path, "default")
	require.NoError(t, err)
	require.NoError(t, opened.Close())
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

func TestRejectedCommitRollsBack(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cll.sqlite")
	require.NoError(t, Init(path, "default"))
	db, err := sql.Open("sqlite", path)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	_, err = db.ExecContext(t.Context(), "CREATE TABLE parent (id INTEGER PRIMARY KEY); CREATE TABLE child (id INTEGER REFERENCES parent(id) DEFERRABLE INITIALLY DEFERRED)")
	require.NoError(t, err)
	store, err := Open(path, "default")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, store.Close()) })

	tx, err := store.Begin(t.Context())
	require.NoError(t, err)
	_, err = tx.Handle().ExecContext(t.Context(), "INSERT INTO child VALUES(1)")
	require.NoError(t, err)
	_, err = tx.Append(t.Context(), cll.AppendInput{Value: bytes.Repeat([]byte{1}, cll.EntryBytes), AppendedAt: time.Now()})
	require.NoError(t, err)
	require.Error(t, tx.Commit(), "the deferred foreign key fails at COMMIT")
	require.NoError(t, tx.Rollback())
	count, err := store.EntryCount(t.Context())
	require.NoError(t, err)
	require.Zero(t, count)
	var children int
	require.NoError(t, db.QueryRowContext(t.Context(), "SELECT COUNT(*) FROM child").Scan(&children))
	require.Zero(t, children)
	tx, err = store.Begin(t.Context())
	require.NoError(t, err)
	require.NoError(t, tx.Rollback())
}

func TestSequenceOfTheWrongTypeIsCorrupt(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cll.sqlite")
	require.NoError(t, Init(path, "default"))
	db, err := sql.Open("sqlite", path)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	value := bytes.Repeat([]byte{9}, cll.EntryBytes)
	_, err = db.ExecContext(t.Context(), "INSERT INTO cll_entries VALUES('default',X'31',?,'2026-09-01T12:00:00.000Z')", value)
	require.NoError(t, err)
	store, err := OpenUnvalidated(path, "default")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, store.Close()) })
	_, err = store.EntryCount(t.Context())
	require.ErrorIs(t, err, cll.ErrCorrupt)
	_, err = store.Append(t.Context(), cll.AppendInput{Value: bytes.Repeat([]byte{1}, cll.EntryBytes), AppendedAt: time.Now()})
	require.ErrorIs(t, err, cll.ErrCorrupt)
	_, err = store.GetEntry(t.Context(), value)
	require.ErrorIs(t, err, cll.ErrCorrupt)
	_, err = store.ScanEntries(t.Context(), 0, 10)
	require.ErrorIs(t, err, cll.ErrCorrupt)
}
