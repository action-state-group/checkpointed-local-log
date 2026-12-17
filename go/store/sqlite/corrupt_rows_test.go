// SPDX-License-Identifier: Apache-2.0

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

func rawLog(t *testing.T) (string, *sql.DB) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "cll.sqlite")
	require.NoError(t, Init(path, "default"))
	db, err := sql.Open("sqlite", path+"?_pragma=busy_timeout(5000)")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	return path, db
}

func openUnvalidated(t *testing.T, path string) *Store {
	t.Helper()
	store, err := OpenUnvalidated(path, "default")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, store.Close()) })
	return store
}

// An entry value stored as TEXT is corrupt, even when its bytes and length
// look right, and whether or not a BLOB row holds the same bytes.
func TestTextEntryValueIsCorrupt(t *testing.T) {
	identity := bytes.Repeat([]byte("a"), cll.EntryBytes)
	for name, blobTwin := range map[string]bool{"text only": false, "text and blob": true} {
		t.Run(name, func(t *testing.T) {
			path, db := rawLog(t)
			_, err := db.Exec("INSERT INTO cll_entries(log_id,seq,value,appended_at) VALUES('default',1,CAST(? AS TEXT),'2026-09-01T12:00:00.000Z')", identity)
			require.NoError(t, err)
			if blobTwin {
				_, err = db.Exec("INSERT INTO cll_entries(log_id,seq,value,appended_at) VALUES('default',2,?,'2026-09-01T12:00:00.000Z')", identity)
				require.NoError(t, err)
			}
			_, err = Open(path, "default")
			require.ErrorIs(t, err, cll.ErrCorrupt)

			store := openUnvalidated(t, path)
			_, err = store.ScanEntries(t.Context(), 0, 10)
			require.ErrorIs(t, err, cll.ErrCorrupt)
			_, err = store.GetEntry(t.Context(), identity)
			require.ErrorIs(t, err, cll.ErrCorrupt)
			var before, after int
			require.NoError(t, db.QueryRow("SELECT COUNT(*) FROM cll_entries").Scan(&before))
			_, err = store.Append(t.Context(), cll.AppendInput{Value: identity, AppendedAt: time.Now()})
			require.ErrorIs(t, err, cll.ErrCorrupt)
			require.NoError(t, db.QueryRow("SELECT COUNT(*) FROM cll_entries").Scan(&after))
			require.Equal(t, before, after)
		})
	}
}

const witnessRow = "INSERT INTO cll_witnesses(log_id,witness_id,checkpoint_size,attempts,witness) VALUES('default','w','1',?,?)"

func TestWitnessAttemptsOutOfRangeIsCorrupt(t *testing.T) {
	for _, attempts := range []any{int64(4294967296), int64(-1), "many"} {
		path, db := rawLog(t)
		_, err := db.Exec(witnessRow, attempts, `{"witnessId":"w","checkpointSize":"1","checkpoint":"AQ==","attempts":4294967296,"nextAttemptAt":"2026-09-01T12:00:00.000Z","permanent":false}`)
		require.NoError(t, err)
		store := openUnvalidated(t, path)
		_, err = store.GetWitness(t.Context(), "w", 1)
		require.ErrorIs(t, err, cll.ErrCorrupt, "%v", attempts)
		_, err = store.PendingWitnesses(t.Context(), time.Now(), 10)
		require.ErrorIs(t, err, cll.ErrCorrupt, "%v", attempts)
	}
}

// The column must be an integer even when its bytes read as the JSON's number.
func TestWitnessAttemptsStoredAsBlobIsCorrupt(t *testing.T) {
	path, db := rawLog(t)
	_, err := db.Exec(witnessRow, []byte("0"), `{"witnessId":"w","checkpointSize":"1","checkpoint":"AQ==","attempts":0,"nextAttemptAt":"2026-09-01T12:00:00.000Z","permanent":false}`)
	require.NoError(t, err)
	store := openUnvalidated(t, path)
	_, err = store.GetWitness(t.Context(), "w", 1)
	require.ErrorIs(t, err, cll.ErrCorrupt)
	_, err = store.PendingWitnesses(t.Context(), time.Now(), 10)
	require.ErrorIs(t, err, cll.ErrCorrupt)
}

// Bad arguments are invalid before any stored row is read.
func TestPendingWitnessArgumentsAreCheckedBeforeRows(t *testing.T) {
	path, db := rawLog(t)
	_, err := db.Exec(witnessRow, 0, "not json")
	require.NoError(t, err)
	store := openUnvalidated(t, path)
	_, err = store.PendingWitnesses(t.Context(), time.Now(), 0)
	require.ErrorIs(t, err, cll.ErrInvalid)
	_, err = store.PendingWitnessesFor(t.Context(), "w", time.Now(), 0)
	require.ErrorIs(t, err, cll.ErrInvalid)
	_, err = store.PendingWitnessesFor(t.Context(), "", time.Now(), 10)
	require.ErrorIs(t, err, cll.ErrInvalid)
	_, err = store.PendingWitnesses(t.Context(), time.Now(), 10)
	require.ErrorIs(t, err, cll.ErrCorrupt)
}

// An optional witness member stored as null is corrupt, not absent
// (docs/backend-contract.md, Optional values).
func TestWitnessOptionalMemberNullIsCorrupt(t *testing.T) {
	path, db := rawLog(t)
	_, err := db.Exec(witnessRow, 0, `{"witnessId":"w","checkpointSize":"1","checkpoint":"AQ==","attempts":0,"nextAttemptAt":"2026-09-01T12:00:00.000Z","permanent":false,"lastError":null}`)
	require.NoError(t, err)
	_, err = Open(path, "default")
	require.ErrorIs(t, err, cll.ErrCorrupt)
	store := openUnvalidated(t, path)
	_, err = store.GetWitness(t.Context(), "w", 1)
	require.ErrorIs(t, err, cll.ErrCorrupt)
}
