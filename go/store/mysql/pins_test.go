// SPDX-License-Identifier: Apache-2.0

package mysql

import (
	"context"
	"database/sql"
	"fmt"
	"testing"
	"time"

	"github.com/action-state-group/checkpointed-local-log/go/cll"
	"github.com/action-state-group/checkpointed-local-log/go/internal/storetest"
	mysqldriver "github.com/go-sql-driver/mysql"
	"github.com/stretchr/testify/require"
)

func TestSQLPins(t *testing.T) {
	dsn, terminate := startMySQL(t)
	t.Cleanup(terminate)
	require.NoError(t, Init(t.Context(), dsn, "bootstrap"))
	db, err := sql.Open("mysql", dsn)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, db.Close()) })

	cfg, err := mysqldriver.ParseDSN(dsn)
	require.NoError(t, err)
	cfg.User = "root"
	admin, err := sql.Open("mysql", cfg.FormatDSN())
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, admin.Close()) })

	storetest.RunSQLPins(t, storetest.SQLPinFixture{
		Init:         func(logID string) error { return Init(t.Context(), dsn, logID) },
		InitWithHash: func(logID string, h cll.Hash) error { return InitWithHash(t.Context(), dsn, logID, h) },
		Open:         func(logID string) (storetest.SQLPinStore, error) { return Open(t.Context(), dsn, logID) },
		OpenWithHash: func(logID string, h cll.Hash) (storetest.SQLPinStore, error) {
			return OpenWithHash(t.Context(), dsn, logID, h)
		},
		OpenUnvalidated:   func(logID string) (storetest.SQLPinStore, error) { return OpenUnvalidated(t.Context(), dsn, logID) },
		DB:                db,
		LastSeqBadError:   "stored entry sequence is out of range",
		GuardedMetaFormat: true,
		InstallOrderTriggers: func(t *testing.T, logID string) (func() []string, func(bool)) {
			t.Helper()
			stmts := []string{
				`CREATE TABLE test_stmt_log (id INT AUTO_INCREMENT PRIMARY KEY, op VARCHAR(255) NOT NULL) ENGINE=InnoDB`,
				`CREATE TABLE test_stmt_fail (fail_witness INT NOT NULL) ENGINE=InnoDB`,
				`INSERT INTO test_stmt_fail(fail_witness) VALUES (0)`,
				fmt.Sprintf(`CREATE TRIGGER test_tr_entries AFTER INSERT ON cll_entries FOR EACH ROW
					BEGIN IF NEW.log_id = '%s' THEN INSERT INTO test_stmt_log(op) VALUES(CONCAT('entries:insert:', NEW.seq)); END IF; END`, logID),
				fmt.Sprintf(`CREATE TRIGGER test_tr_meta AFTER UPDATE ON cll_meta FOR EACH ROW
					BEGIN IF NEW.log_id = '%s' THEN INSERT INTO test_stmt_log(op) VALUES('meta:update'); END IF; END`, logID),
				fmt.Sprintf(`CREATE TRIGGER test_tr_nodes AFTER INSERT ON cll_nodes FOR EACH ROW
					BEGIN IF NEW.log_id = '%s' THEN INSERT INTO test_stmt_log(op) VALUES(CONCAT('nodes:insert:', NEW.position)); END IF; END`, logID),
				fmt.Sprintf(`CREATE TRIGGER test_tr_wit_fail BEFORE INSERT ON cll_witnesses FOR EACH ROW
					BEGIN IF NEW.log_id = '%s' AND (SELECT fail_witness FROM test_stmt_fail LIMIT 1) = 1 THEN SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'injected witness insert failure'; END IF; END`, logID),
				fmt.Sprintf(`CREATE TRIGGER test_tr_wit_ins AFTER INSERT ON cll_witnesses FOR EACH ROW
					BEGIN IF NEW.log_id = '%s' THEN INSERT INTO test_stmt_log(op) VALUES(CONCAT('witnesses:insert:', NEW.witness_id, ':', NEW.checkpoint_size)); END IF; END`, logID),
				fmt.Sprintf(`CREATE TRIGGER test_tr_wit_upd AFTER UPDATE ON cll_witnesses FOR EACH ROW
					BEGIN IF NEW.log_id = '%s' THEN INSERT INTO test_stmt_log(op) VALUES(CONCAT('witnesses:update:', NEW.witness_id, ':', NEW.checkpoint_size, ':', NEW.attempts)); END IF; END`, logID),
			}
			for _, stmt := range stmts {
				_, err := admin.ExecContext(t.Context(), stmt)
				require.NoError(t, err, stmt)
			}
			return func() []string {
					return storetest.ReadOrderEvents(t, db)
				}, func(fail bool) {
					v := 0
					if fail {
						v = 1
					}
					_, err := admin.ExecContext(t.Context(), "UPDATE test_stmt_fail SET fail_witness=?", v)
					require.NoError(t, err)
				}
		},
	})

	// MySQL-specific behavior preserved by design.
	t.Run("mysql_specific_behavior", func(t *testing.T) {
		ctx := t.Context()
		require.NoError(t, Init(ctx, dsn, "pin-mysql-spec"))
		s, err := Open(ctx, dsn, "pin-mysql-spec")
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, s.Close()) })

		// Read validates arguments before hitting the DB; write begins tx first.
		cancelled, cancel := context.WithCancel(ctx)
		cancel()
		_, err = s.GetEntry(cancelled, []byte{1})
		require.ErrorIs(t, err, cll.ErrInvalid)
		_, err = s.Append(cancelled, cll.AppendInput{Value: []byte{1}, AppendedAt: time.Now()})
		require.ErrorIs(t, err, context.Canceled)

		// Deleted cll_meta row during Append returns raw sql.ErrNoRows via lockMetadata.
		_, err = db.ExecContext(ctx, "DELETE FROM cll_meta WHERE log_id='pin-mysql-spec'")
		require.NoError(t, err)
		_, err = s.Append(ctx, cll.AppendInput{Value: storetest.Value(1), AppendedAt: time.Date(2026, 9, 1, 12, 0, 0, 0, time.UTC)})
		require.ErrorIs(t, err, sql.ErrNoRows)
	})
}

// A never-opened Store value still rejects invalid read arguments with
// cll.ErrInvalid instead of panicking.
func TestZeroStoreInvalidArgs(t *testing.T) {
	ctx := t.Context()
	now := time.Date(2026, 9, 1, 12, 0, 0, 0, time.UTC)
	var s Store

	_, err := s.GetEntry(ctx, []byte{1})
	require.ErrorIs(t, err, cll.ErrInvalid)
	_, err = s.ScanEntries(ctx, 0, 0)
	require.ErrorIs(t, err, cll.ErrInvalid)
	_, err = s.ScanEntries(ctx, cll.MaxPortableInteger+1, 1)
	require.ErrorIs(t, err, cll.ErrInvalid)
	_, err = s.GetWitness(ctx, "", 1)
	require.ErrorIs(t, err, cll.ErrInvalid)
	_, err = s.GetWitness(ctx, "primary", 0)
	require.ErrorIs(t, err, cll.ErrInvalid)
	_, err = s.PendingWitnesses(ctx, now, 0)
	require.ErrorIs(t, err, cll.ErrInvalid)
	_, err = s.PendingWitnessesFor(ctx, "", now, 1)
	require.ErrorIs(t, err, cll.ErrInvalid)
}
