// SPDX-License-Identifier: Apache-2.0

package postgres

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/action-state-group/checkpointed-local-log/go/cll"
	"github.com/action-state-group/checkpointed-local-log/go/internal/storetest"
	"github.com/stretchr/testify/require"
)

func TestSQLPins(t *testing.T) {
	dsn := startPostgres(t)
	require.NoError(t, Init(t.Context(), dsn, "bootstrap"))
	db := connect(t, dsn)

	storetest.RunSQLPins(t, storetest.SQLPinFixture{
		Init:         func(logID string) error { return Init(t.Context(), dsn, logID) },
		InitWithHash: func(logID string, h cll.Hash) error { return InitWithHash(t.Context(), dsn, logID, h) },
		Open:         func(logID string) (storetest.SQLPinStore, error) { return Open(t.Context(), dsn, logID) },
		OpenWithHash: func(logID string, h cll.Hash) (storetest.SQLPinStore, error) {
			return OpenWithHash(t.Context(), dsn, logID, h)
		},
		OpenUnvalidated:   func(logID string) (storetest.SQLPinStore, error) { return OpenUnvalidated(t.Context(), dsn, logID) },
		DB:                db,
		Rebind:            rebind,
		LastSeqBadError:   "stored entry sequence is out of range",
		GuardedMetaFormat: true,
		InstallOrderTriggers: func(t *testing.T, logID string) (func() []string, func(bool)) {
			t.Helper()
			stmts := []string{
				`CREATE TABLE test_stmt_log (id SERIAL PRIMARY KEY, op TEXT NOT NULL)`,
				`CREATE TABLE test_stmt_fail (fail_witness INT NOT NULL)`,
				`INSERT INTO test_stmt_fail(fail_witness) VALUES (0)`,
				`CREATE OR REPLACE FUNCTION test_tr_fn() RETURNS TRIGGER AS $$
				BEGIN
					IF NEW.log_id <> TG_ARGV[0] THEN RETURN NEW; END IF;
					IF TG_TABLE_NAME = 'cll_entries' AND TG_OP = 'INSERT' THEN
						INSERT INTO test_stmt_log(op) VALUES('entries:insert:' || NEW.seq);
					ELSIF TG_TABLE_NAME = 'cll_meta' AND TG_OP = 'UPDATE' THEN
						INSERT INTO test_stmt_log(op) VALUES('meta:update');
					ELSIF TG_TABLE_NAME = 'cll_nodes' AND TG_OP = 'INSERT' THEN
						INSERT INTO test_stmt_log(op) VALUES('nodes:insert:' || NEW.position);
					ELSIF TG_TABLE_NAME = 'cll_witnesses' AND TG_OP = 'INSERT' AND TG_WHEN = 'BEFORE' THEN
						IF (SELECT fail_witness FROM test_stmt_fail LIMIT 1) = 1 THEN
							RAISE EXCEPTION 'injected witness insert failure';
						END IF;
					ELSIF TG_TABLE_NAME = 'cll_witnesses' AND TG_OP = 'INSERT' AND TG_WHEN = 'AFTER' THEN
						INSERT INTO test_stmt_log(op) VALUES('witnesses:insert:' || NEW.witness_id || ':' || NEW.checkpoint_size);
					ELSIF TG_TABLE_NAME = 'cll_witnesses' AND TG_OP = 'UPDATE' THEN
						INSERT INTO test_stmt_log(op) VALUES('witnesses:update:' || NEW.witness_id || ':' || NEW.checkpoint_size || ':' || NEW.attempts);
					END IF;
					RETURN NEW;
				END;
				$$ LANGUAGE plpgsql`,
				fmt.Sprintf(`CREATE TRIGGER test_tr_entries AFTER INSERT ON cll_entries FOR EACH ROW EXECUTE FUNCTION test_tr_fn('%s')`, logID),
				fmt.Sprintf(`CREATE TRIGGER test_tr_meta AFTER UPDATE ON cll_meta FOR EACH ROW EXECUTE FUNCTION test_tr_fn('%s')`, logID),
				fmt.Sprintf(`CREATE TRIGGER test_tr_nodes AFTER INSERT ON cll_nodes FOR EACH ROW EXECUTE FUNCTION test_tr_fn('%s')`, logID),
				fmt.Sprintf(`CREATE TRIGGER test_tr_wit_fail BEFORE INSERT ON cll_witnesses FOR EACH ROW EXECUTE FUNCTION test_tr_fn('%s')`, logID),
				fmt.Sprintf(`CREATE TRIGGER test_tr_wit_ins AFTER INSERT ON cll_witnesses FOR EACH ROW EXECUTE FUNCTION test_tr_fn('%s')`, logID),
				fmt.Sprintf(`CREATE TRIGGER test_tr_wit_upd AFTER UPDATE ON cll_witnesses FOR EACH ROW EXECUTE FUNCTION test_tr_fn('%s')`, logID),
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
					_, err := db.ExecContext(t.Context(), "UPDATE test_stmt_fail SET fail_witness=$1", v)
					require.NoError(t, err)
				}
		},
	})

	// PostgreSQL-specific behavior preserved by design.
	t.Run("postgres_specific_behavior", func(t *testing.T) {
		ctx := t.Context()
		s := initOpen(t, dsn, "pin-pg-spec")

		// PostgreSQL validates arguments before BeginTx on both reads and writes.
		cancelled, cancel := context.WithCancel(ctx)
		cancel()
		_, err := s.GetEntry(cancelled, []byte{1})
		require.ErrorIs(t, err, cll.ErrInvalid)
		_, err = s.Append(cancelled, cll.AppendInput{Value: []byte{1}, AppendedAt: time.Now()})
		require.ErrorIs(t, err, cll.ErrInvalid)

		// Deleted cll_meta row during Append returns ErrCorrupt via lockLog.
		_, err = db.ExecContext(ctx, "DELETE FROM cll_meta WHERE log_id='pin-pg-spec'")
		require.NoError(t, err)
		_, err = s.Append(ctx, cll.AppendInput{Value: storetest.Value(1), AppendedAt: time.Date(2026, 9, 1, 12, 0, 0, 0, time.UTC)})
		require.ErrorIs(t, err, cll.ErrCorrupt)
		require.ErrorContains(t, err, "missing CLL metadata")
	})
}

// A never-opened Store value still rejects invalid arguments with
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
	_, err = s.Append(ctx, cll.AppendInput{Value: []byte{1}, AppendedAt: now})
	require.ErrorIs(t, err, cll.ErrInvalid)
	err = s.CommitWitness(ctx, 0, cll.WitnessState{})
	require.ErrorIs(t, err, cll.ErrInvalid)
}
