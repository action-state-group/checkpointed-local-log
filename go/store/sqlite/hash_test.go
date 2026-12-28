package sqlite

import (
	"bytes"
	"database/sql"
	"path/filepath"
	"testing"
	"time"

	"github.com/action-state-group/checkpointed-local-log/go/cll"
	"github.com/action-state-group/checkpointed-local-log/go/internal/sqltx/sqltxtest"
	"github.com/action-state-group/checkpointed-local-log/go/internal/storetest"
	"github.com/stretchr/testify/require"
)

func tableNamesIn(t *testing.T, path string) []string {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	require.NoError(t, err)
	defer db.Close()
	rows, err := db.Query("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")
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

// A SHA-256 database holds the cll_* tables and nothing else; a SHA-384 log
// adds cll384_* tables beside them without touching them.
func TestSHA256InitCreatesOnlyTheOriginalTables(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cll.db")
	require.NoError(t, Init(path, "default"))
	require.Equal(t, []string{"cll_entries", "cll_meta", "cll_nodes", "cll_witnesses"}, tableNamesIn(t, path))
	store, err := Open(path, "default")
	require.NoError(t, err)
	require.Equal(t, cll.HashSHA256, store.Hash())
	require.NoError(t, store.Close())
}

func TestSHA384LogUsesItsOwnTablesAndReadsItsHashBack(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cll.db")
	require.NoError(t, InitWithHash(path, "cnsa", cll.HashSHA384))
	require.Equal(t, []string{"cll384_entries", "cll384_meta", "cll384_nodes", "cll384_witnesses"}, tableNamesIn(t, path))

	store, err := Open(path, "cnsa")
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

	store, err = Open(path, "cnsa")
	require.NoError(t, err)
	entry, err := store.GetEntry(t.Context(), value)
	require.NoError(t, err)
	require.Equal(t, uint64(1), entry.Seq)
	require.NoError(t, store.Close())
}

// A log ID is one hash's: asking for the other refuses, naming the hash found,
// and a database that holds both lets only the asked hash open.
func TestAnIDTheOtherHashUsesIsRefused(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cll.db")
	require.NoError(t, InitWithHash(path, "cnsa", cll.HashSHA384))
	require.NoError(t, Init(path, "plain"))

	err := Init(path, "cnsa")
	require.ErrorIs(t, err, cll.ErrUnsupported)
	require.ErrorContains(t, err, `"sha384"`)
	err = InitWithHash(path, "plain", cll.HashSHA384)
	require.ErrorIs(t, err, cll.ErrUnsupported)
	require.ErrorContains(t, err, `"sha256"`)
	_, err = OpenWithHash(path, "cnsa", cll.HashSHA256)
	require.ErrorIs(t, err, cll.ErrUnsupported)
	require.ErrorContains(t, err, `"sha384"`)

	// Written by a release that does not know cll384_*: the same ID in both.
	db, err := sql.Open("sqlite", path)
	require.NoError(t, err)
	_, err = db.Exec(`INSERT INTO cll_meta(log_id,state) VALUES('cnsa',(SELECT state FROM cll_meta WHERE log_id='plain'))`)
	require.NoError(t, err)
	require.NoError(t, db.Close())
	_, err = Open(path, "cnsa")
	require.ErrorIs(t, err, cll.ErrUnsupported)
	require.ErrorContains(t, err, "OpenWithHash")
	// An ID in both sets still initializes for either hash: init creates
	// nothing for a log that exists, so an app that runs it at every start works.
	require.NoError(t, Init(path, "cnsa"))
	require.NoError(t, InitWithHash(path, "cnsa", cll.HashSHA384))
	for _, h := range []cll.Hash{cll.HashSHA256, cll.HashSHA384} {
		store, err := OpenWithHash(path, "cnsa", h)
		require.NoError(t, err)
		require.Equal(t, h, store.Hash())
		require.NoError(t, store.Close())
	}
}

func TestSHA384ContractAndCrossHandle(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cll384.sqlite")
	t.Run("contract", func(t *testing.T) {
		require.NoError(t, InitWithHash(path, "contract384", cll.HashSHA384))
		store, err := Open(path, "contract384")
		require.NoError(t, err)
		t.Cleanup(func() { _ = store.Close() })
		storetest.Run(t, store)

		reopened, err := Open(path, "contract384")
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, reopened.Close()) })
		entries, err := reopened.ScanEntries(t.Context(), 0, 10)
		require.NoError(t, err)
		require.Len(t, entries, 2)
	})

	t.Run("cross-handle", func(t *testing.T) {
		require.NoError(t, InitWithHash(path, "shared384", cll.HashSHA384))
		first, err := Open(path, "shared384")
		require.NoError(t, err)
		second, err := Open(path, "shared384")
		require.NoError(t, err)
		t.Cleanup(func() {
			require.NoError(t, first.Close())
			require.NoError(t, second.Close())
		})
		storetest.CrossHandle(t, first, second)
	})

	t.Run("transactions", func(t *testing.T) {
		db, err := sql.Open("sqlite", path+"?_busy_timeout=5000")
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, db.Close()) })
		sqltxtest.Run(t, sqltxtest.Fixture{
			Init:            func(logID string) error { return InitWithHash(path, logID, cll.HashSHA384) },
			Open:            func(logID string) (sqltxtest.Store, error) { return Open(path, logID) },
			OpenUnvalidated: func(logID string) (sqltxtest.Store, error) { return OpenUnvalidated(path, logID) },
			DB:              db,
			Hash:            cll.HashSHA384,
		})
	})
}

func TestSHA384PendingWitnesses(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pending384.sqlite")
	require.NoError(t, InitWithHash(path, "cnsa-pending", cll.HashSHA384))
	store, err := Open(path, "cnsa-pending")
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
	path := filepath.Join(t.TempDir(), "race384.sqlite")
	require.NoError(t, InitWithHash(path, "race384", cll.HashSHA384))
	store, err := Open(path, "race384")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, store.Close()) })

	// External writer takes the write lock and claims sequence 1 on cll384_entries;
	// a racing Append on the same SHA-384 log contends and receives cll.ErrContention.
	holder, err := sql.Open("sqlite", path)
	require.NoError(t, err)
	holder.SetMaxOpenConns(1)
	t.Cleanup(func() { require.NoError(t, holder.Close()) })

	at := time.Date(2026, 12, 27, 0, 0, 0, 0, time.UTC)
	valWinner := bytes.Repeat([]byte{0xaa}, 48)
	valLoser := bytes.Repeat([]byte{0xbb}, 48)

	_, err = holder.ExecContext(t.Context(), "BEGIN IMMEDIATE")
	require.NoError(t, err)
	_, err = holder.ExecContext(t.Context(),
		"INSERT INTO cll384_entries(log_id,seq,value,appended_at) VALUES('race384',1,?,'2026-12-27T00:00:00.000Z')",
		valWinner,
	)
	require.NoError(t, err)

	_, err = store.Append(t.Context(), cll.AppendInput{Value: valLoser, AppendedAt: at})
	require.ErrorIs(t, err, cll.ErrContention)

	_, err = holder.ExecContext(t.Context(), "COMMIT")
	require.NoError(t, err)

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
// returns cll.ErrCorrupt, matching MySQL and PostgreSQL.
func TestUnknownLogInSHA384OnlyDatabaseIsCorrupt(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sha384-only.sqlite")
	require.NoError(t, InitWithHash(path, "cnsa", cll.HashSHA384))

	_, err := Open(path, "unknown")
	require.ErrorIs(t, err, cll.ErrCorrupt)
	_, err = OpenUnvalidated(path, "unknown")
	require.ErrorIs(t, err, cll.ErrCorrupt)
	_, err = OpenWithHash(path, "unknown", cll.HashSHA256)
	require.ErrorIs(t, err, cll.ErrCorrupt)
	_, err = OpenWithHash(path, "unknown", cll.HashSHA384)
	require.ErrorIs(t, err, cll.ErrCorrupt)
}

// SQLite table names are ASCII case-insensitive, so a database whose tables
// were created with uppercase names (for example CLL_ENTRIES) still opens.
func TestOpenAcceptsMixedCaseTableNames(t *testing.T) {
	for _, tc := range []struct {
		name   string
		hash   cll.Hash
		oldTbl string
		newTbl string
	}{
		{"sha256", cll.HashSHA256, "cll_entries", "CLL_ENTRIES"},
		{"sha384", cll.HashSHA384, "cll384_entries", "CLL384_ENTRIES"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), tc.name+".sqlite")
			require.NoError(t, InitWithHash(path, "case-log", tc.hash))

			db, err := sql.Open("sqlite", path)
			require.NoError(t, err)
			_, err = db.Exec("ALTER TABLE " + tc.oldTbl + " RENAME TO tmp_entries")
			require.NoError(t, err)
			_, err = db.Exec("ALTER TABLE tmp_entries RENAME TO " + tc.newTbl)
			require.NoError(t, err)
			var stored string
			require.NoError(t, db.QueryRow("SELECT name FROM sqlite_master WHERE type='table' AND lower(name)=?", tc.oldTbl).Scan(&stored))
			require.Equal(t, tc.newTbl, stored)
			require.NoError(t, db.Close())

			s, err := Open(path, "case-log")
			require.NoError(t, err)
			require.Equal(t, tc.hash, s.Hash())
			require.NoError(t, s.Close())

			s, err = OpenUnvalidated(path, "case-log")
			require.NoError(t, err)
			require.Equal(t, tc.hash, s.Hash())
			require.NoError(t, s.Close())

			s, err = OpenWithHash(path, "case-log", tc.hash)
			require.NoError(t, err)
			require.Equal(t, tc.hash, s.Hash())
			require.NoError(t, s.Close())
		})
	}
}

// Dropping any of the four CLL tables (for either hash) makes Open,
// OpenUnvalidated, and OpenWithHash return cll.ErrCorrupt.
func TestOpenRejectsEachMissingTable(t *testing.T) {
	for _, tc := range []struct {
		name   string
		hash   cll.Hash
		prefix string
	}{
		{"sha256", cll.HashSHA256, "cll_"},
		{"sha384", cll.HashSHA384, "cll384_"},
	} {
		for _, suffix := range []string{"meta", "entries", "nodes", "witnesses"} {
			table := tc.prefix + suffix
			t.Run(tc.name+"_drop_"+table, func(t *testing.T) {
				path := filepath.Join(t.TempDir(), table+".sqlite")
				require.NoError(t, InitWithHash(path, "drop-log", tc.hash))

				db, err := sql.Open("sqlite", path)
				require.NoError(t, err)
				_, err = db.Exec("DROP TABLE " + table)
				require.NoError(t, err)
				require.NoError(t, db.Close())

				_, err = Open(path, "drop-log")
				require.ErrorIs(t, err, cll.ErrCorrupt)
				_, err = OpenUnvalidated(path, "drop-log")
				require.ErrorIs(t, err, cll.ErrCorrupt)
				_, err = OpenWithHash(path, "drop-log", tc.hash)
				require.ErrorIs(t, err, cll.ErrCorrupt)
			})
		}
	}
}
