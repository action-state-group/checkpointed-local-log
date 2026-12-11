// SPDX-License-Identifier: Apache-2.0

package mysql

import (
	"database/sql"
	"testing"
	"time"

	"github.com/action-state-group/checkpointed-local-log/go/cll"
	"github.com/stretchr/testify/require"
)

// Bad arguments are invalid before any stored row is read.
func TestPendingWitnessArgumentsAreCheckedBeforeRows(t *testing.T) {
	dsn, terminate := startMySQL(t)
	t.Cleanup(terminate)
	require.NoError(t, Init(t.Context(), dsn, "arguments"))
	db, err := sql.Open("mysql", dsn)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	_, err = db.ExecContext(t.Context(), "INSERT INTO cll_witnesses(log_id,witness_id,checkpoint_size,attempts,witness) VALUES('arguments','w','1',0,'not json')")
	require.NoError(t, err)
	store, err := OpenUnvalidated(t.Context(), dsn, "arguments")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, store.Close()) })

	_, err = store.PendingWitnesses(t.Context(), time.Now(), 0)
	require.ErrorIs(t, err, cll.ErrInvalid)
	_, err = store.PendingWitnessesFor(t.Context(), "w", time.Now(), 0)
	require.ErrorIs(t, err, cll.ErrInvalid)
	_, err = store.PendingWitnessesFor(t.Context(), "", time.Now(), 10)
	require.ErrorIs(t, err, cll.ErrInvalid)
	_, err = store.PendingWitnesses(t.Context(), time.Now(), 10)
	require.ErrorIs(t, err, cll.ErrCorrupt)
}
