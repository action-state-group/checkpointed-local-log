package sqlite

import (
	"bytes"
	"database/sql"
	"path/filepath"
	"testing"
	"time"

	"github.com/action-state-group/checkpointed-local-log/go/cll"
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
