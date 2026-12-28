// Package sqltxtest checks the transaction capability and the unvalidated open
// against a SQL backend, beyond the shared conformance vectors.
package sqltxtest

import (
	"bytes"
	"context"
	"database/sql"
	"testing"
	"time"

	"github.com/action-state-group/checkpointed-local-log/go/cll"
	"github.com/stretchr/testify/require"
)

// Store is a SQL backend with the transaction capability.
type Store interface {
	cll.Backend
	cll.EntryCounter
	cll.TransactionalStore
}

// Fixture is one database. Each log ID is its own log in it.
type Fixture struct {
	Init            func(logID string) error
	Open            func(logID string) (Store, error)
	OpenUnvalidated func(logID string) (Store, error)
	// DB is a connection of the application's own to the same database.
	DB *sql.DB
	// Rebind turns the ? placeholders below into the database's own; nil
	// leaves them.
	Rebind func(string) string
	// Hash is the log hash of the logs created by Init; empty means SHA-256.
	Hash cll.Hash
	// MissingLogErrorSubstring, when non-empty, pins a known non-ErrCorrupt
	// error from OpenUnvalidated on a missing log ID (e.g. a SHA-384-only SQLite
	// DB where cll_meta does not exist).
	MissingLogErrorSubstring string
}

var at = time.Date(2026, 9, 1, 12, 0, 0, 0, time.UTC)

// Run executes the checks.
func Run(t *testing.T, fixture Fixture) {
	t.Helper()
	hash := fixture.Hash.Normalize()
	width := hash.Width()
	tablePrefix := "cll_"
	idPrefix := ""
	if hash == cll.HashSHA384 {
		tablePrefix = "cll384_"
		idPrefix = "sha384-"
	}
	id := func(name string) string { return idPrefix + name }
	value := func(n byte) []byte { return bytes.Repeat([]byte{n}, width) }
	input := func(n byte) cll.AppendInput { return cll.AppendInput{Value: value(n), AppendedAt: at} }
	state := func() cll.State {
		node := value('0')
		return cll.State{Hash: hash.Canonical(), Size: 1, IndexedSeq: 1, Nodes: [][]byte{node}, Checkpoint: &cll.CheckpointState{
			Bytes: []byte("checkpoint-1"), Size: 1, IndexedSeq: 1, Peaks: [][]byte{node},
		}}
	}
	bind := fixture.Rebind
	if bind == nil {
		bind = func(query string) string { return query }
	}
	_, err := fixture.DB.ExecContext(t.Context(), "CREATE TABLE IF NOT EXISTS caller_rows (log_id VARCHAR(191) NOT NULL, n INTEGER NOT NULL)")
	require.NoError(t, err)

	open := func(t *testing.T, logID string) Store {
		t.Helper()
		require.NoError(t, fixture.Init(logID))
		store, err := fixture.Open(logID)
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, store.Close()) })
		return store
	}
	rows := func(t *testing.T, logID string) (count int) {
		t.Helper()
		require.NoError(t, fixture.DB.QueryRowContext(t.Context(), bind("SELECT COUNT(*) FROM caller_rows WHERE log_id=?"), logID).Scan(&count))
		return count
	}
	begin := func(t *testing.T, store Store) cll.Transaction {
		t.Helper()
		tx, err := store.Begin(t.Context())
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, tx.Rollback()) })
		return tx
	}
	insertRow := func(t *testing.T, tx cll.Transaction, logID string) {
		t.Helper()
		_, err := tx.Handle().ExecContext(t.Context(), bind("INSERT INTO caller_rows VALUES(?,1)"), logID)
		require.NoError(t, err)
	}
	count := func(t *testing.T, store Store) uint64 {
		t.Helper()
		n, err := store.EntryCount(t.Context())
		require.NoError(t, err)
		return n
	}

	for name, commit := range map[string]bool{"commit": true, "rollback": false} {
		t.Run("application row, entry and checkpoint "+name, func(t *testing.T) {
			logID := id("together-" + name)
			store := open(t, logID)
			tx := begin(t, store)
			insertRow(t, tx, logID)
			result, err := tx.Append(t.Context(), input(1))
			require.NoError(t, err)
			require.Equal(t, uint64(1), result.Entry.Seq)
			require.NoError(t, tx.CommitCLL(t.Context(), 0, nil, state()))
			require.Zero(t, rows(t, logID))
			want := 0
			if commit {
				require.NoError(t, tx.Commit())
				want = 1
			} else {
				require.NoError(t, tx.Rollback())
			}
			require.Equal(t, want, rows(t, logID))
			require.Equal(t, uint64(want), count(t, store))
			loaded, err := store.LoadCLL(t.Context())
			require.NoError(t, err)
			require.Equal(t, uint64(want), loaded.Size)
		})
	}

	t.Run("a failed operation leaves only rollback", func(t *testing.T) {
		store := open(t, id("doomed"))
		tx := begin(t, store)
		_, err := tx.Append(t.Context(), input(1))
		require.NoError(t, err)
		_, err = tx.Append(t.Context(), cll.AppendInput{Value: []byte("short"), AppendedAt: at})
		require.ErrorIs(t, err, cll.ErrInvalid)
		_, err = tx.Append(t.Context(), input(2))
		require.ErrorIs(t, err, cll.ErrInvalid)
		require.ErrorIs(t, tx.Commit(), cll.ErrInvalid)
		require.Zero(t, count(t, store))
	})

	t.Run("a transaction the database ended writes nothing", func(t *testing.T) {
		for logName, finish := range map[string]func(*testing.T, cll.Transaction) error{
			"ended-append": func(t *testing.T, tx cll.Transaction) error {
				_, err := tx.Append(t.Context(), input(2))
				return err
			},
			"ended-commit-cll": func(t *testing.T, tx cll.Transaction) error {
				return tx.CommitCLL(t.Context(), 0, nil, state())
			},
			"ended-commit": func(_ *testing.T, tx cll.Transaction) error { return tx.Commit() },
		} {
			logID := id(logName)
			store := open(t, logID)
			tx := begin(t, store)
			insertRow(t, tx, logID)
			_, err := tx.Append(t.Context(), input(1))
			require.NoError(t, err)
			_, err = tx.Handle().ExecContext(t.Context(), "ROLLBACK")
			require.NoError(t, err)
			require.ErrorIs(t, finish(t, tx), cll.ErrContention, logID)
			require.NoError(t, tx.Rollback(), logID)
			require.Zero(t, count(t, store), logID)
			require.Zero(t, rows(t, logID), logID)
			loaded, err := store.LoadCLL(t.Context())
			require.NoError(t, err)
			require.Zero(t, loaded.Size, logID)
		}
	})

	t.Run("the store refuses other work while a transaction is open", func(t *testing.T) {
		store := open(t, id("busy-handle"))
		tx := begin(t, store)
		_, err := store.Append(t.Context(), input(1))
		require.ErrorIs(t, err, cll.ErrInvalid)
		_, err = store.EntryCount(t.Context())
		require.ErrorIs(t, err, cll.ErrInvalid)
		_, err = store.LoadCLL(t.Context())
		require.ErrorIs(t, err, cll.ErrInvalid)
		_, err = store.GetWitness(t.Context(), "primary", 1)
		require.ErrorIs(t, err, cll.ErrInvalid)
		_, err = store.Begin(t.Context())
		require.ErrorIs(t, err, cll.ErrInvalid)
		require.ErrorIs(t, store.Close(), cll.ErrInvalid)
		_, err = tx.Append(t.Context(), input(1))
		require.NoError(t, err)
		require.NoError(t, tx.Commit())
		require.NoError(t, tx.Rollback())
		require.ErrorIs(t, tx.Commit(), cll.ErrInvalid)
		_, err = tx.Handle().ExecContext(t.Context(), "SELECT 1")
		require.Error(t, err, "the handle must not outlive the transaction")
		require.Equal(t, uint64(1), count(t, store))
		require.NoError(t, store.Close())
		_, err = store.Begin(t.Context())
		require.ErrorIs(t, err, cll.ErrClosed)
	})

	t.Run("cancelled contexts leave the store usable", func(t *testing.T) {
		store := open(t, id("cancelled"))
		cancelled, cancel := context.WithCancel(t.Context())
		cancel()
		_, err := store.Begin(cancelled)
		require.ErrorIs(t, err, context.Canceled)

		beginContext, cancelBegin := context.WithCancel(t.Context())
		tx, err := store.Begin(beginContext)
		require.NoError(t, err)
		cancelBegin() // bounds only Begin
		_, err = tx.Append(t.Context(), input(1))
		require.NoError(t, err)
		require.NoError(t, tx.Commit())

		tx = begin(t, store)
		_, err = tx.Append(cancelled, input(2))
		require.Error(t, err)
		require.Error(t, tx.Commit())
		require.NoError(t, tx.Rollback())
		_, err = store.Append(t.Context(), input(3))
		require.NoError(t, err)
		require.Equal(t, uint64(2), count(t, store))
	})

	t.Run("open without validation", func(t *testing.T) {
		logID := id("unvalidated")
		store := open(t, logID)
		for _, n := range []byte{1, 2, 3} {
			_, err := store.Append(t.Context(), input(n))
			require.NoError(t, err)
		}
		_, err := fixture.DB.ExecContext(t.Context(), bind("UPDATE "+tablePrefix+"entries SET appended_at='damaged' WHERE log_id=? AND seq=2"), logID)
		require.NoError(t, err)
		_, err = fixture.Open(logID)
		require.ErrorIs(t, err, cll.ErrCorrupt)
		skipping, err := fixture.OpenUnvalidated(logID)
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, skipping.Close()) })
		result, err := skipping.Append(t.Context(), input(4))
		require.NoError(t, err)
		require.Equal(t, uint64(4), result.Entry.Seq)
		_, err = skipping.GetEntry(t.Context(), value(2))
		require.ErrorIs(t, err, cll.ErrCorrupt)
		_, err = fixture.OpenUnvalidated(id("no-such-log"))
		if fixture.MissingLogErrorSubstring != "" {
			require.ErrorContains(t, err, fixture.MissingLogErrorSubstring)
		} else {
			require.ErrorIs(t, err, cll.ErrCorrupt)
		}
	})

	t.Run("a witness row that disagrees with its index is corrupt", func(t *testing.T) {
		logID := id("witness-index")
		store := open(t, logID)
		next := state()
		witness := cll.WitnessState{WitnessID: "primary", CheckpointSize: 1, Checkpoint: []byte("checkpoint-1"), NextAttemptAt: at}
		next.Witnesses = []cll.WitnessState{witness}
		require.NoError(t, store.CommitCLL(t.Context(), 0, nil, next))
		_, err := fixture.DB.ExecContext(t.Context(), bind("UPDATE "+tablePrefix+"witnesses SET attempts=1 WHERE log_id=?"), logID)
		require.NoError(t, err)
		skipping, err := fixture.OpenUnvalidated(logID)
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, skipping.Close()) })
		witness.Attempts = 1
		require.ErrorIs(t, skipping.CommitWitness(t.Context(), 0, witness), cll.ErrCorrupt)
	})

	t.Run("a bad last sequence is corrupt", func(t *testing.T) {
		logID := id("bad-last")
		require.NoError(t, fixture.Init(logID))
		_, err := fixture.DB.ExecContext(t.Context(), bind("INSERT INTO "+tablePrefix+"entries(log_id,seq,value,appended_at) VALUES(?,0,?,'2026-09-01T12:00:00.000Z')"), logID, value(9))
		require.NoError(t, err)
		store, err := fixture.OpenUnvalidated(logID)
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, store.Close()) })
		_, err = store.Append(t.Context(), input(1))
		require.ErrorIs(t, err, cll.ErrCorrupt)
		_, err = store.EntryCount(t.Context())
		require.ErrorIs(t, err, cll.ErrCorrupt)
	})
}
