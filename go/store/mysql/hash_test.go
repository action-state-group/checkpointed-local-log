package mysql

import (
	"bytes"
	"database/sql"
	"testing"
	"time"

	"github.com/action-state-group/checkpointed-local-log/go/cll"
	"github.com/stretchr/testify/require"
)

func hashTables(t *testing.T, db *sql.DB) []string {
	t.Helper()
	rows, err := db.QueryContext(t.Context(), "SELECT table_name FROM information_schema.tables WHERE table_schema=DATABASE() ORDER BY table_name")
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
	dsn, stop := startMySQL(t)
	t.Cleanup(stop)
	db := func() *sql.DB {
		d, err := sql.Open("mysql", dsn)
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, d.Close()) })
		return d
	}()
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
	dsn, stop := startMySQL(t)
	t.Cleanup(stop)
	db := func() *sql.DB {
		d, err := sql.Open("mysql", dsn)
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, d.Close()) })
		return d
	}()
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
