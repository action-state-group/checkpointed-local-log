// SPDX-License-Identifier: Apache-2.0

package mysql

import (
	"database/sql"
	"strings"
	"testing"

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
