package postgres

import (
	"bytes"
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/action-state-group/checkpointed-local-log/go/cll"
	"github.com/action-state-group/checkpointed-local-log/go/internal/sqltx/sqltxtest"
	"github.com/action-state-group/checkpointed-local-log/go/internal/storetest"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"
)

func hashTables(t *testing.T, db *sql.DB) []string {
	t.Helper()
	rows, err := db.QueryContext(t.Context(), "SELECT table_name FROM information_schema.tables WHERE table_schema='public' ORDER BY table_name")
	require.NoError(t, err)
	defer rows.Close()
	var names []string
	for rows.Next() {
		var name string
		require.NoError(t, rows.Scan(&name))
		names = append(names, name)
	}
	require.NoError(t, rows.Err())
	return names
}

// A SHA-256 database holds the cll_* tables only; a SHA-384 log adds cll384_*
// tables beside them and reads its hash back from them.
func TestSHA384LogUsesItsOwnTables(t *testing.T) {
	dsn := startPostgres(t)
	db := connect(t, dsn)
	require.NoError(t, Init(t.Context(), dsn, "plain"))
	require.Equal(t, []string{"cll_entries", "cll_meta", "cll_nodes", "cll_witnesses"}, hashTables(t, db))
	require.NoError(t, InitWithHash(t.Context(), dsn, "cnsa", cll.HashSHA384))
	require.Equal(t, []string{"cll384_entries", "cll384_meta", "cll384_nodes", "cll384_witnesses", "cll_entries", "cll_meta", "cll_nodes", "cll_witnesses"}, hashTables(t, db))

	plain, err := Open(t.Context(), dsn, "plain")
	require.NoError(t, err)
	require.Equal(t, cll.HashSHA256, plain.Hash())
	require.NoError(t, plain.Close())

	store, err := Open(t.Context(), dsn, "cnsa")
	require.NoError(t, err)
	require.Equal(t, cll.HashSHA384, store.Hash())
	state, err := store.LoadCLL(t.Context())
	require.NoError(t, err)
	require.Equal(t, cll.HashSHA384, state.LogHash())
	value := bytes.Repeat([]byte{9}, 48)
	at := time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)
	_, err = store.Append(t.Context(), cll.AppendInput{Value: value, AppendedAt: at})
	require.NoError(t, err)
	_, err = store.Append(t.Context(), cll.AppendInput{Value: bytes.Repeat([]byte{9}, 32), AppendedAt: at})
	require.ErrorIs(t, err, cll.ErrInvalid)
	require.NoError(t, store.Close())

	store, err = Open(t.Context(), dsn, "cnsa")
	require.NoError(t, err)
	entry, err := store.GetEntry(t.Context(), value)
	require.NoError(t, err)
	require.Equal(t, uint64(1), entry.Seq)
	require.NoError(t, store.Close())
}

// A log ID is one hash's: asking for the other refuses, naming the hash found,
// and an ID found under both lets only the asked hash open.
func TestAnIDTheOtherHashUsesIsRefused(t *testing.T) {
	dsn := startPostgres(t)
	db := connect(t, dsn)
	require.NoError(t, InitWithHash(t.Context(), dsn, "cnsa", cll.HashSHA384))
	require.NoError(t, Init(t.Context(), dsn, "plain"))

	err := Init(t.Context(), dsn, "cnsa")
	require.ErrorIs(t, err, cll.ErrUnsupported)
	require.ErrorContains(t, err, `"sha384"`)
	err = InitWithHash(t.Context(), dsn, "plain", cll.HashSHA384)
	require.ErrorIs(t, err, cll.ErrUnsupported)
	require.ErrorContains(t, err, `"sha256"`)
	_, err = OpenWithHash(t.Context(), dsn, "cnsa", cll.HashSHA256)
	require.ErrorIs(t, err, cll.ErrUnsupported)
	require.ErrorContains(t, err, `"sha384"`)

	// Written by a release that does not know cll384_*: the same ID in both.
	_, err = db.ExecContext(t.Context(), `INSERT INTO cll_meta(log_id,state) SELECT 'cnsa',state FROM cll_meta WHERE log_id='plain'`)
	require.NoError(t, err)
	_, err = Open(t.Context(), dsn, "cnsa")
	require.ErrorIs(t, err, cll.ErrUnsupported)
	require.ErrorContains(t, err, "OpenWithHash")
	for _, h := range []cll.Hash{cll.HashSHA256, cll.HashSHA384} {
		store, err := OpenWithHash(t.Context(), dsn, "cnsa", h)
		require.NoError(t, err)
		require.Equal(t, h, store.Hash())
		require.NoError(t, store.Close())
	}
}

func TestSHA384ContractAndCrossHandle(t *testing.T) {
	dsn := startPostgres(t)
	t.Run("contract", func(t *testing.T) {
		require.NoError(t, InitWithHash(t.Context(), dsn, "contract384", cll.HashSHA384))
		store, err := Open(t.Context(), dsn, "contract384")
		require.NoError(t, err)
		t.Cleanup(func() { _ = store.Close() })
		storetest.Run(t, store)
	})

	t.Run("cross-handle", func(t *testing.T) {
		require.NoError(t, InitWithHash(t.Context(), dsn, "shared384", cll.HashSHA384))
		first, err := Open(t.Context(), dsn, "shared384")
		require.NoError(t, err)
		second, err := Open(t.Context(), dsn, "shared384")
		require.NoError(t, err)
		t.Cleanup(func() {
			require.NoError(t, first.Close())
			require.NoError(t, second.Close())
		})
		storetest.CrossHandle(t, first, second)
	})

	db := connect(t, dsn)
	t.Run("transactions", func(t *testing.T) {
		sqltxtest.Run(t, sqltxtest.Fixture{
			Init:            func(logID string) error { return InitWithHash(t.Context(), dsn, logID, cll.HashSHA384) },
			Open:            func(logID string) (sqltxtest.Store, error) { return Open(t.Context(), dsn, logID) },
			OpenUnvalidated: func(logID string) (sqltxtest.Store, error) { return OpenUnvalidated(t.Context(), dsn, logID) },
			DB:              db,
			Rebind:          rebind,
			Hash:            cll.HashSHA384,
		})
	})

	// A duplicate key in a table that is not one of the log's eight tables —
	// including application tables named cll_* or cll384_* — is not reported as
	// cll.ErrContention.
	t.Run("non-log duplicate key on SHA-384 log is not contention", func(t *testing.T) {
		for _, table := range []string{"deferred384", "cll_orders", "cll384_orders"} {
			t.Run(table, func(t *testing.T) {
				_, err := db.ExecContext(t.Context(), "CREATE TABLE "+table+" (n INTEGER, UNIQUE(n) DEFERRABLE INITIALLY DEFERRED)")
				require.NoError(t, err)
				logID := "deferred-" + table
				require.NoError(t, InitWithHash(t.Context(), dsn, logID, cll.HashSHA384))
				s, err := Open(t.Context(), dsn, logID)
				require.NoError(t, err)
				t.Cleanup(func() { require.NoError(t, s.Close()) })
				tx, err := s.Begin(t.Context())
				require.NoError(t, err)
				_, err = tx.Handle().ExecContext(t.Context(), "INSERT INTO "+table+" VALUES(1),(1)")
				require.NoError(t, err)
				_, err = tx.Append(t.Context(), cll.AppendInput{
					Value:      bytes.Repeat([]byte{0x44}, 48),
					AppendedAt: time.Date(2026, 12, 27, 0, 0, 0, 0, time.UTC),
				})
				require.NoError(t, err)
				err = tx.Commit()
				var pgErr *pgconn.PgError
				require.True(t, errors.As(err, &pgErr), "%v", err)
				require.Equal(t, "23505", pgErr.Code)
				require.Equal(t, table, pgErr.TableName)
				require.NotErrorIs(t, err, cll.ErrContention)
				count, err := s.EntryCount(t.Context())
				require.NoError(t, err)
				require.Zero(t, count)
			})
		}
	})
}

func TestSHA384PendingWitnesses(t *testing.T) {
	dsn := startPostgres(t)
	require.NoError(t, InitWithHash(t.Context(), dsn, "cnsa-pending", cll.HashSHA384))
	store, err := Open(t.Context(), dsn, "cnsa-pending")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, store.Close()) })

	at := time.Date(2026, 12, 27, 0, 0, 0, 0, time.UTC)
	val := bytes.Repeat([]byte{0x11}, 48)
	_, err = store.Append(t.Context(), cll.AppendInput{Value: val, AppendedAt: at})
	require.NoError(t, err)

	node := bytes.Repeat([]byte{0x22}, 48)
	witness := cll.WitnessState{
		WitnessID:      "primary",
		CheckpointSize: 1,
		Checkpoint:     []byte("checkpoint-sha384"),
		NextAttemptAt:  at,
	}
	require.NoError(t, store.CommitCLL(t.Context(), 0, nil, cll.State{
		Hash:       cll.HashSHA384,
		Size:       1,
		IndexedSeq: 1,
		Nodes:      [][]byte{node},
		Checkpoint: &cll.CheckpointState{Bytes: []byte("checkpoint-sha384"), Size: 1, IndexedSeq: 1, Peaks: [][]byte{node}},
		Witnesses:  []cll.WitnessState{witness},
	}))

	t.Run("PendingWitnesses", func(t *testing.T) {
		due, err := store.PendingWitnesses(t.Context(), at, 10)
		require.NoError(t, err)
		require.Len(t, due, 1)
		require.Equal(t, "primary", due[0].WitnessID)
		require.Equal(t, uint64(1), due[0].CheckpointSize)
	})

	t.Run("PendingWitnessesFor", func(t *testing.T) {
		dueFor, err := store.PendingWitnessesFor(t.Context(), "primary", at, 10)
		require.NoError(t, err)
		require.Len(t, dueFor, 1)
		require.Equal(t, "primary", dueFor[0].WitnessID)
		require.Equal(t, uint64(1), dueFor[0].CheckpointSize)
	})
}

func TestSHA384TwoWriterRace(t *testing.T) {
	dsn := startPostgres(t)
	require.NoError(t, InitWithHash(t.Context(), dsn, "race384", cll.HashSHA384))
	store, err := Open(t.Context(), dsn, "race384")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, store.Close()) })

	db := connect(t, dsn)
	at := time.Date(2026, 12, 27, 0, 0, 0, 0, time.UTC)
	valWinner := bytes.Repeat([]byte{0xaa}, 48)
	valLoser := bytes.Repeat([]byte{0xbb}, 48)

	// Writer B claims sequence 1 in cll384_entries without locking cll384_meta;
	// Writer A (store.Append) reads MAX(seq)==0 and blocks on the primary key
	// until Writer B commits, then loses the race with SQLSTATE 23505 on cll384_entries.
	txB, err := db.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = txB.Rollback() })
	var holderPID int
	require.NoError(t, txB.QueryRowContext(t.Context(), "SELECT pg_backend_pid()").Scan(&holderPID))
	_, err = txB.ExecContext(t.Context(),
		"INSERT INTO cll384_entries(log_id,seq,value,appended_at) VALUES($1,1,$2,$3)",
		"race384", valWinner, "2026-12-27T00:00:00.000Z",
	)
	require.NoError(t, err)

	errCh := make(chan error, 1)
	go func() {
		_, appendErr := store.Append(t.Context(), cll.AppendInput{Value: valLoser, AppendedAt: at})
		errCh <- appendErr
	}()

	waitBlocked(t, db, holderPID)
	require.NoError(t, txB.Commit())

	loserErr := <-errCh
	var pgErr *pgconn.PgError
	require.True(t, errors.As(loserErr, &pgErr), "%v", loserErr)
	require.Equal(t, "23505", pgErr.Code)
	require.Equal(t, "cll384_entries", pgErr.TableName)
	require.ErrorIs(t, loserErr, cll.ErrContention)

	winner, err := store.GetEntry(t.Context(), valWinner)
	require.NoError(t, err)
	require.Equal(t, uint64(1), winner.Seq)
	_, err = store.GetEntry(t.Context(), valLoser)
	require.ErrorIs(t, err, cll.ErrNotFound)

	retried, err := store.Append(t.Context(), cll.AppendInput{Value: valLoser, AppendedAt: at})
	require.NoError(t, err)
	require.Equal(t, uint64(2), retried.Entry.Seq)
}

// Opening an unknown log ID on a database that holds only a SHA-384 log
// returns cll.ErrCorrupt.
func TestUnknownLogInSHA384OnlyDatabaseIsCorrupt(t *testing.T) {
	dsn := startPostgres(t)
	require.NoError(t, InitWithHash(t.Context(), dsn, "cnsa", cll.HashSHA384))

	_, err := Open(t.Context(), dsn, "unknown")
	require.ErrorIs(t, err, cll.ErrCorrupt)
	_, err = OpenUnvalidated(t.Context(), dsn, "unknown")
	require.ErrorIs(t, err, cll.ErrCorrupt)
	_, err = OpenWithHash(t.Context(), dsn, "unknown", cll.HashSHA256)
	require.ErrorIs(t, err, cll.ErrCorrupt)
	_, err = OpenWithHash(t.Context(), dsn, "unknown", cll.HashSHA384)
	require.ErrorIs(t, err, cll.ErrCorrupt)
}
