// SPDX-License-Identifier: Apache-2.0

package sqlite

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"
	"time"

	"github.com/action-state-group/checkpointed-local-log/go/cll"
	"github.com/action-state-group/checkpointed-local-log/go/internal/storetest"
	"github.com/action-state-group/checkpointed-local-log/go/mmr"
	"github.com/stretchr/testify/require"
)

// TestSQLLockIsolationAndReadOrder pins SQLite's transaction lock modes
// (plain BEGIN for WAL snapshot reads vs BEGIN IMMEDIATE for serialized writes)
// and exact read-order fault precedence on both untouched main and the
// refactored store.
func TestSQLLockIsolationAndReadOrder(t *testing.T) {
	ctx := t.Context()
	at := time.Date(2026, 9, 1, 12, 0, 0, 0, time.UTC)

	t.Run("begin_read_vs_begin_immediate_write", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "lockmode.sqlite")
		require.NoError(t, Init(path, "lock"))
		store, err := Open(path, "lock")
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, store.Close()) })

		_, err = store.Append(ctx, cll.AppendInput{Value: storetest.Value(1), AppendedAt: at})
		require.NoError(t, err)
		tree, err := mmr.NewWithLeafFormat(nil, mmr.LeafFormatMMR01)
		require.NoError(t, err)
		_, err = tree.Append(storetest.Value(1))
		require.NoError(t, err)
		peaks, err := tree.PeakHashesAt(tree.Size())
		require.NoError(t, err)
		w := cll.WitnessState{WitnessID: "primary", CheckpointSize: 1, Checkpoint: []byte("cp-1"), NextAttemptAt: at}
		require.NoError(t, store.CommitCLL(ctx, 0, nil, cll.State{
			Size: 1, IndexedSeq: 1, Nodes: tree.Nodes(),
			Checkpoint: &cll.CheckpointState{Bytes: []byte("cp-1"), Size: 1, IndexedSeq: 1, Peaks: peaks},
			Witnesses:  []cll.WitnessState{w},
		}))

		// Hold an external BEGIN IMMEDIATE write lock on the database file.
		holder, err := sql.Open("sqlite", path)
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, holder.Close()) })
		conn, err := holder.Conn(ctx)
		require.NoError(t, err)
		t.Cleanup(func() { _ = conn.Close() })
		_, err = conn.ExecContext(ctx, "BEGIN IMMEDIATE")
		require.NoError(t, err)
		defer func() { _, _ = conn.ExecContext(context.Background(), "ROLLBACK") }()

		// Every read operation uses plain BEGIN and succeeds immediately under WAL.
		readCtx, cancelRead := context.WithTimeout(ctx, 500*time.Millisecond)
		defer cancelRead()
		_, err = store.LoadCLL(readCtx)
		require.NoError(t, err)
		_, err = store.GetEntry(readCtx, storetest.Value(1))
		require.NoError(t, err)
		_, err = store.ScanEntries(readCtx, 0, 5)
		require.NoError(t, err)
		_, err = store.EntryCount(readCtx)
		require.NoError(t, err)
		gotW, err := store.GetWitness(readCtx, "primary", 1)
		require.NoError(t, err)
		_, err = store.PendingWitnesses(readCtx, at.Add(time.Hour), 5)
		require.NoError(t, err)
		_, err = store.PendingWitnessesFor(readCtx, "primary", at.Add(time.Hour), 5)
		require.NoError(t, err)

		// Every write operation uses BEGIN IMMEDIATE and blocks behind the external writer.
		for _, tc := range []struct {
			name string
			run  func(context.Context) error
		}{
			{"Append", func(c context.Context) error {
				_, err := store.Append(c, cll.AppendInput{Value: storetest.Value(2), AppendedAt: at})
				return err
			}},
			{"CommitCLL", func(c context.Context) error {
				return store.CommitCLL(c, 99, nil, cll.State{})
			}},
			{"CommitWitness", func(c context.Context) error {
				upd := gotW
				upd.Attempts = 1
				return store.CommitWitness(c, 0, upd)
			}},
			{"Begin", func(c context.Context) error {
				tx, err := store.Begin(c)
				if err == nil {
					_ = tx.Rollback()
				}
				return err
			}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				shortCtx, cancel := context.WithTimeout(ctx, 150*time.Millisecond)
				defer cancel()
				err := tc.run(shortCtx)
				require.Error(t, err)
			})
		}
	})

	t.Run("read_order_precedence", func(t *testing.T) {
		// LoadCLL reads cll_meta -> cll_nodes -> cll_witnesses in order.
		path := filepath.Join(t.TempDir(), "order.sqlite")
		require.NoError(t, Init(path, "meta-first"))
		require.NoError(t, Init(path, "nodes-second"))
		require.NoError(t, Init(path, "entry-order"))
		db, err := sql.Open("sqlite", path)
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, db.Close()) })

		// Both cll_meta and cll_nodes corrupt: cll_meta fails first.
		_, err = db.ExecContext(ctx, "UPDATE cll_meta SET state='not-json' WHERE log_id='meta-first'")
		require.NoError(t, err)
		_, err = db.ExecContext(ctx, "INSERT INTO cll_nodes(log_id,position,node) VALUES('meta-first',5,?)", storetest.Value(1))
		require.NoError(t, err)
		s1, err := OpenUnvalidated(path, "meta-first")
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, s1.Close()) })
		_, err = s1.LoadCLL(ctx)
		require.ErrorIs(t, err, cll.ErrCorrupt)
		require.ErrorContains(t, err, "decode CLL metadata")

		// Valid cll_meta, both cll_nodes and cll_witnesses corrupt: cll_nodes fails before cll_witnesses.
		_, err = db.ExecContext(ctx, "INSERT INTO cll_nodes(log_id,position,node) VALUES('nodes-second',5,?)", storetest.Value(1))
		require.NoError(t, err)
		_, err = db.ExecContext(ctx, "INSERT INTO cll_witnesses(log_id,witness_id,checkpoint_size,attempts,witness) VALUES('nodes-second','w','1',0,'not-json')")
		require.NoError(t, err)
		s2, err := OpenUnvalidated(path, "nodes-second")
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, s2.Close()) })
		_, err = s2.LoadCLL(ctx)
		require.ErrorIs(t, err, cll.ErrCorrupt)
		require.ErrorContains(t, err, "stored node positions are not dense")

		// Entry lookup checks TEXT value before binary lookup, and binary lookup before lastSeq.
		vText := []byte("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
		_, err = db.ExecContext(ctx, "INSERT INTO cll_entries(log_id,seq,value,appended_at) VALUES('entry-order',0,CAST(? AS TEXT),'bad-time')", vText)
		require.NoError(t, err)
		_, err = db.ExecContext(ctx, "INSERT INTO cll_entries(log_id,seq,value,appended_at) VALUES('entry-order',1,?,'bad-time')", storetest.Value(2))
		require.NoError(t, err)
		s3, err := OpenUnvalidated(path, "entry-order")
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, s3.Close()) })
		_, err = s3.GetEntry(ctx, vText)
		require.ErrorIs(t, err, cll.ErrCorrupt)
		require.ErrorContains(t, err, "stored entry value is not binary")
		_, err = s3.Append(ctx, cll.AppendInput{Value: storetest.Value(2), AppendedAt: at})
		require.ErrorIs(t, err, cll.ErrCorrupt)
		require.ErrorContains(t, err, "stored entry time is invalid")
	})
}
