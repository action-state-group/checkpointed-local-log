// SPDX-License-Identifier: Apache-2.0

package sqlite

import (
	"context"
	"database/sql"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/action-state-group/checkpointed-local-log/go/cll"
	"github.com/action-state-group/checkpointed-local-log/go/internal/storetest"
	"github.com/stretchr/testify/require"
)

func TestSQLPins(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pins.sqlite")
	require.NoError(t, Init(path, "bootstrap"))
	db, err := sql.Open("sqlite", path+"?_pragma=busy_timeout(5000)")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, db.Close()) })

	storetest.RunSQLPins(t, storetest.SQLPinFixture{
		Init:            func(logID string) error { return Init(path, logID) },
		InitWithHash:    func(logID string, h cll.Hash) error { return InitWithHash(path, logID, h) },
		Open:            func(logID string) (storetest.SQLPinStore, error) { return Open(path, logID) },
		OpenWithHash:    func(logID string, h cll.Hash) (storetest.SQLPinStore, error) { return OpenWithHash(path, logID, h) },
		OpenUnvalidated: func(logID string) (storetest.SQLPinStore, error) { return OpenUnvalidated(path, logID) },
		DB:              db,
		LastSeqBadError: "stored entry sequence is invalid",
		InstallOrderTriggers: func(t *testing.T, logID string) (func() []string, func(bool)) {
			t.Helper()
			stmts := []string{
				`CREATE TABLE test_stmt_log (id INTEGER PRIMARY KEY AUTOINCREMENT, op TEXT NOT NULL)`,
				`CREATE TABLE test_stmt_fail (fail_witness INTEGER NOT NULL)`,
				`INSERT INTO test_stmt_fail(fail_witness) VALUES (0)`,
				fmt.Sprintf(`CREATE TRIGGER test_tr_entries AFTER INSERT ON cll_entries WHEN NEW.log_id = '%s'
					BEGIN INSERT INTO test_stmt_log(op) VALUES('entries:insert:' || NEW.seq); END`, logID),
				fmt.Sprintf(`CREATE TRIGGER test_tr_meta AFTER UPDATE ON cll_meta WHEN NEW.log_id = '%s'
					BEGIN INSERT INTO test_stmt_log(op) VALUES('meta:update'); END`, logID),
				fmt.Sprintf(`CREATE TRIGGER test_tr_nodes AFTER INSERT ON cll_nodes WHEN NEW.log_id = '%s'
					BEGIN INSERT INTO test_stmt_log(op) VALUES('nodes:insert:' || NEW.position); END`, logID),
				fmt.Sprintf(`CREATE TRIGGER test_tr_wit_fail BEFORE INSERT ON cll_witnesses WHEN NEW.log_id = '%s' AND (SELECT fail_witness FROM test_stmt_fail LIMIT 1) = 1
					BEGIN SELECT RAISE(ABORT, 'injected witness insert failure'); END`, logID),
				fmt.Sprintf(`CREATE TRIGGER test_tr_wit_ins AFTER INSERT ON cll_witnesses WHEN NEW.log_id = '%s'
					BEGIN INSERT INTO test_stmt_log(op) VALUES('witnesses:insert:' || NEW.witness_id || ':' || NEW.checkpoint_size); END`, logID),
				fmt.Sprintf(`CREATE TRIGGER test_tr_wit_upd AFTER UPDATE ON cll_witnesses WHEN NEW.log_id = '%s'
					BEGIN INSERT INTO test_stmt_log(op) VALUES('witnesses:update:' || NEW.witness_id || ':' || NEW.checkpoint_size || ':' || NEW.attempts); END`, logID),
			}
			for _, stmt := range stmts {
				_, err := db.ExecContext(t.Context(), stmt)
				require.NoError(t, err, stmt)
			}
			return func() []string {
					return storetest.ReadOrderEvents(t, db)
				}, func(fail bool) {
					v := 0
					if fail {
						v = 1
					}
					_, err := db.ExecContext(t.Context(), "UPDATE test_stmt_fail SET fail_witness=?", v)
					require.NoError(t, err)
				}
		},
	})

	// SQLite-specific behavior preserved by design.
	t.Run("sqlite_specific_behavior", func(t *testing.T) {
		ctx := t.Context()
		p := filepath.Join(t.TempDir(), "specific.sqlite")
		require.NoError(t, Init(p, "spec"))
		s, err := Open(p, "spec")
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, s.Close()) })

		// Cancelled context fails before argument checks in SQLite's transaction wrapper.
		cancelled, cancel := context.WithCancel(ctx)
		cancel()
		_, err = s.GetEntry(cancelled, []byte{1})
		require.ErrorIs(t, err, context.Canceled)
		_, err = s.Append(cancelled, cll.AppendInput{Value: []byte{1}, AppendedAt: time.Now()})
		require.ErrorIs(t, err, context.Canceled)

		// SQLite loadState uses json.Unmarshal directly and refuses leafSize-only metadata.
		rawDB, err := sql.Open("sqlite", p+"?_pragma=busy_timeout(5000)")
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, rawDB.Close()) })
		_, err = rawDB.ExecContext(ctx, `UPDATE cll_meta SET state='{"leafSize":"0","indexedSeq":"0","nodes":[],"witnesses":[],"leaf":"mmr-profile-01"}' WHERE log_id='spec'`)
		require.NoError(t, err)
		_, err = s.LoadCLL(ctx)
		require.ErrorIs(t, err, cll.ErrCorrupt)
		require.ErrorContains(t, err, "stored CLL size is invalid")
	})
}
