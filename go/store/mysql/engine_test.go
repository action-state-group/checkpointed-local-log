// SPDX-License-Identifier: Apache-2.0

package mysql

import (
	"context"
	"database/sql"
	"strings"
	"testing"
	"time"

	"github.com/action-state-group/checkpointed-local-log/go/cll"
	"github.com/stretchr/testify/require"
)

func TestOpenRequiresInnoDB(t *testing.T) {
	dsn, terminate := startMySQL(t)
	t.Cleanup(terminate)
	db, err := sql.Open("mysql", dsn)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	exec := func(statement string) {
		t.Helper()
		_, err := db.ExecContext(t.Context(), statement)
		require.NoError(t, err)
	}
	count := func(query string) (n int) {
		t.Helper()
		require.NoError(t, db.QueryRowContext(t.Context(), query).Scan(&n))
		return n
	}
	tables := func() int {
		return count("SELECT COUNT(*) FROM information_schema.tables WHERE table_schema=DATABASE() AND table_name LIKE 'cll\\_%'")
	}
	refused := func(message string) {
		t.Helper()
		_, openErr := Open(t.Context(), dsn, "default")
		_, fastErr := OpenUnvalidated(t.Context(), dsn, "default")
		for _, err := range []error{openErr, fastErr} {
			require.ErrorIs(t, err, cll.ErrCorrupt)
			require.ErrorContains(t, err, message)
		}
	}

	// Only a MyISAM table: refused with nothing created or written.
	exec(strings.Replace(schemaStatements[0], "InnoDB", "MyISAM", 1))
	refused("table cll_meta has engine MyISAM")
	err = Init(t.Context(), dsn, "default")
	require.ErrorIs(t, err, cll.ErrCorrupt)
	require.ErrorContains(t, err, "table cll_meta has engine MyISAM")
	require.Equal(t, 1, tables())
	require.Zero(t, count("SELECT COUNT(*) FROM cll_meta"))
	exec("DROP TABLE cll_meta")

	// DDL that yields another engine is caught before the metadata insert.
	original := schemaStatements[2]
	schemaStatements[2] = strings.Replace(original, "InnoDB", "MyISAM", 1)
	err = Init(t.Context(), dsn, "default")
	schemaStatements[2] = original
	require.ErrorIs(t, err, cll.ErrCorrupt)
	require.Zero(t, count("SELECT COUNT(*) FROM cll_meta"))
	exec("DROP TABLE cll_nodes")

	require.NoError(t, Init(t.Context(), dsn, "default"))
	for _, open := range []func() (*Store, error){
		func() (*Store, error) { return Open(t.Context(), dsn, "default") },
		func() (*Store, error) { return OpenUnvalidated(t.Context(), dsn, "default") },
	} {
		store, err := open()
		require.NoError(t, err)
		require.NoError(t, store.Close())
	}

	exec("ALTER TABLE cll_nodes ENGINE=MyISAM")
	refused("table cll_nodes has engine MyISAM")
	require.ErrorIs(t, Init(t.Context(), dsn, "another"), cll.ErrCorrupt)
	require.Equal(t, 1, count("SELECT COUNT(*) FROM cll_meta"))

	exec("DROP TABLE cll_nodes")
	refused("missing table cll_nodes")
	exec("CREATE VIEW cll_nodes AS SELECT 1 AS position")
	refused("table cll_nodes has engine none")

	// A failed metadata query is a driver error, not corruption.
	conn, err := db.Conn(t.Context())
	require.NoError(t, err)
	var id int64
	require.NoError(t, conn.QueryRowContext(t.Context(), "SELECT CONNECTION_ID()").Scan(&id))
	_, err = db.ExecContext(t.Context(), "KILL ?", id)
	require.NoError(t, err)
	err = checkSchema(t.Context(), conn, logRef{id: "default", hash: cll.HashSHA256}, true)
	require.Error(t, err)
	require.NotErrorIs(t, err, cll.ErrCorrupt)
	_ = conn.Close()
}

// Log and witness IDs are compared exactly, on new tables and on tables an
// earlier release made with the server's case-ignoring collation.
func TestIDsAreComparedWithCase(t *testing.T) {
	dsn, terminate := startMySQL(t)
	t.Cleanup(terminate)
	db, err := sql.Open("mysql", dsn)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	exec := func(statement string) {
		t.Helper()
		_, err := db.ExecContext(t.Context(), statement)
		require.NoError(t, err)
	}
	witness := func() {
		t.Helper()
		exec("INSERT INTO cll_witnesses(log_id,witness_id,checkpoint_size,attempts,witness) VALUES('demo','primary','1',0,'{}')")
	}
	absent := func(store *Store) {
		t.Helper()
		_, err := store.GetWitness(t.Context(), "PRIMARY", 1)
		require.ErrorIs(t, err, cll.ErrNotFound)
		pending, err := store.PendingWitnessesFor(t.Context(), "PRIMARY", time.Now(), 10)
		require.NoError(t, err)
		require.Empty(t, pending)
		err = store.CommitWitness(t.Context(), 0, cll.WitnessState{WitnessID: "PRIMARY", CheckpointSize: 1, Checkpoint: []byte{1}, Attempts: 1, NextAttemptAt: time.Now()})
		require.Error(t, err)
	}

	// An earlier release's tables.
	for _, statement := range schemaStatements {
		exec(strings.ReplaceAll(statement, " CHARACTER SET utf8mb4 COLLATE utf8mb4_bin", ""))
	}
	require.NoError(t, Init(t.Context(), dsn, "demo"))
	require.ErrorIs(t, Init(t.Context(), dsn, "DEMO"), cll.ErrInvalid)
	for _, open := range []func(context.Context, string, string) (*Store, error){Open, OpenUnvalidated} {
		_, err := open(t.Context(), dsn, "DEMO")
		require.ErrorIs(t, err, cll.ErrInvalid)
	}
	store, err := OpenUnvalidated(t.Context(), dsn, "demo")
	require.NoError(t, err)
	witness()
	absent(store)
	require.NoError(t, store.Close())

	// New tables hold both spellings apart.
	for _, table := range []string{"cll_meta", "cll_entries", "cll_nodes", "cll_witnesses"} {
		exec("DROP TABLE " + table)
	}
	require.NoError(t, Init(t.Context(), dsn, "demo"))
	require.NoError(t, Init(t.Context(), dsn, "DEMO"))
	store, err = OpenUnvalidated(t.Context(), dsn, "demo")
	require.NoError(t, err)
	witness()
	absent(store)
	exec("INSERT INTO cll_witnesses(log_id,witness_id,checkpoint_size,attempts,witness) VALUES('demo','PRIMARY','1',0,'{}')")
	require.NoError(t, store.Close())
}
