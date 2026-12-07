package sqlite

import (
	"bytes"
	"database/sql"
	"path/filepath"
	"testing"

	"github.com/action-state-group/checkpointed-local-log/go/cll"
	"github.com/action-state-group/checkpointed-local-log/go/cll/conformance"
	"github.com/action-state-group/checkpointed-local-log/go/internal/storetest"
	"github.com/stretchr/testify/require"
	_ "modernc.org/sqlite"
)

func TestContractAndReopen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cll.sqlite")
	require.NoError(t, Init(path, "default"))
	store, err := Open(path, "default")
	require.NoError(t, err)
	storetest.Run(t, store)
	reopened, err := Open(path, "default")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, reopened.Close()) })
	entries, err := reopened.ScanEntries(t.Context(), 0, 10)
	require.NoError(t, err)
	require.Len(t, entries, 2)
}

func TestCrossHandleDenseSequences(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cll.sqlite")
	require.NoError(t, Init(path, "shared"))
	first, err := Open(path, "shared")
	require.NoError(t, err)
	second, err := Open(path, "shared")
	require.NoError(t, err)
	t.Cleanup(func() {
		require.NoError(t, first.Close())
		require.NoError(t, second.Close())
	})
	storetest.CrossHandle(t, first, second)
}

func TestReadUsesStableSnapshotAcrossExternalWriter(t *testing.T) {
	path := filepath.Join(t.TempDir(), "snapshot.sqlite")
	require.NoError(t, Init(path, "snapshot"))
	store, err := Open(path, "snapshot")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, store.Close()) })

	external, err := sql.Open("sqlite", path)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, external.Close()) })
	_, err = external.Exec("PRAGMA journal_mode=WAL; PRAGMA busy_timeout=5000")
	require.NoError(t, err)

	err = store.withRead(t.Context(), func(q queryer) error {
		var before int
		if err := q.QueryRowContext(t.Context(), "SELECT COUNT(*) FROM cll_nodes WHERE log_id=?", "snapshot").Scan(&before); err != nil {
			return err
		}
		require.Zero(t, before)
		if _, err := external.ExecContext(t.Context(), "INSERT INTO cll_nodes(log_id,position,node) VALUES(?,?,?)", "snapshot", 0, bytes.Repeat([]byte{1}, cll.EntryBytes)); err != nil {
			return err
		}
		var during int
		if err := q.QueryRowContext(t.Context(), "SELECT COUNT(*) FROM cll_nodes WHERE log_id=?", "snapshot").Scan(&during); err != nil {
			return err
		}
		require.Zero(t, during)
		return nil
	})
	require.NoError(t, err)

	var after int
	require.NoError(t, external.QueryRowContext(t.Context(), "SELECT COUNT(*) FROM cll_nodes WHERE log_id=?", "snapshot").Scan(&after))
	require.Equal(t, 1, after)
}

func TestApplicationTableCoexistence(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cll.sqlite")
	db, err := sql.Open("sqlite", path)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	storetest.SQLApplicationTableCoexistence(t, db, func(logID string) (cll.Backend, error) {
		if err := Init(path, logID); err != nil {
			return nil, err
		}
		return Open(path, logID)
	})
}

func TestConformanceVectors(t *testing.T) {
	paths := map[any]string{}
	conformance.Run(t, conformance.Config{
		Open: func(t *testing.T) any {
			path := filepath.Join(t.TempDir(), "cll.sqlite")
			require.NoError(t, Init(path, "conformance"))
			store, err := Open(path, "conformance")
			require.NoError(t, err)
			paths[store] = path
			return store
		},
		Reopen: func(t *testing.T, current any) any {
			path := paths[current]
			require.NoError(t, current.(*Store).Close())
			store, err := Open(path, "conformance")
			require.NoError(t, err)
			paths[store] = path
			return store
		},
		SecondHandle: func(t *testing.T, current any) any {
			store, err := Open(paths[current], "conformance")
			require.NoError(t, err)
			return store
		},
	})
}
