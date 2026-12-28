// SPDX-License-Identifier: Apache-2.0

package storetest

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"testing"
	"time"

	"github.com/action-state-group/checkpointed-local-log/go/cll"
	"github.com/action-state-group/checkpointed-local-log/go/mmr"
	"github.com/stretchr/testify/require"
)

// SQLPinStore is a SQL backend implementing the full store interfaces.
type SQLPinStore interface {
	cll.Backend
	cll.EntryCounter
	cll.TransactionalStore
	Hash() cll.Hash
	DefaultsToMMR01() bool
}

// SQLPinFixture wires one SQL backend into the shared SQL pin suite.
type SQLPinFixture struct {
	Init            func(logID string) error
	InitWithHash    func(logID string, h cll.Hash) error
	Open            func(logID string) (SQLPinStore, error)
	OpenWithHash    func(logID string, h cll.Hash) (SQLPinStore, error)
	OpenUnvalidated func(logID string) (SQLPinStore, error)
	// DB is a connection to the same database for direct row inspection and fault injection.
	DB *sql.DB
	// Rebind converts ? placeholders to the backend's placeholder syntax; nil leaves them.
	Rebind func(string) string
	// LastSeqBadError is the error substring returned when cll_entries contains seq=0.
	LastSeqBadError string
	// GuardedMetaFormat reports whether mmr-profile-01 metadata uses leafSize instead of size+trigger.
	GuardedMetaFormat bool
	// InstallOrderTriggers installs write-order triggers for logID and returns a reader
	// for recorded operations plus a toggle to fail the next INSERT into cll_witnesses.
	InstallOrderTriggers func(t *testing.T, logID string) (readEvents func() []string, armWitnessFail func(bool))
}

func pinVal(n byte, width int) []byte { return bytes.Repeat([]byte{n}, width) }

// RunSQLPins pins the shared behavior of the SQL backends: hash resolution,
// lifecycle gating, entry and state operations, witness queries and CAS,
// statement write order, and rollback cleanup.
func RunSQLPins(t *testing.T, f SQLPinFixture) {
	t.Helper()
	bind := f.Rebind
	if bind == nil {
		bind = func(q string) string { return q }
	}
	openFresh := func(t *testing.T, logID string) SQLPinStore {
		t.Helper()
		require.NoError(t, f.Init(logID))
		store, err := f.Open(logID)
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, store.Close()) })
		return store
	}
	openFresh384 := func(t *testing.T, logID string) SQLPinStore {
		t.Helper()
		require.NoError(t, f.InitWithHash(logID, cll.HashSHA384))
		store, err := f.Open(logID)
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, store.Close()) })
		return store
	}
	countRows := func(t *testing.T, table, logID string) (n int) {
		t.Helper()
		require.NoError(t, f.DB.QueryRowContext(t.Context(), bind("SELECT COUNT(*) FROM "+table+" WHERE log_id=?"), logID).Scan(&n))
		return n
	}

	t.Run("hash_resolution_and_conflicts", func(t *testing.T) {
		err := f.InitWithHash("pin-bad-hash", cll.Hash("md5"))
		require.ErrorIs(t, err, cll.ErrInvalid)
		require.ErrorContains(t, err, `unknown log hash "md5"`)
		_, err = f.OpenWithHash("pin-bad-hash", cll.Hash("md5"))
		require.ErrorIs(t, err, cll.ErrInvalid)
		require.ErrorContains(t, err, `unknown log hash "md5"`)

		s256 := openFresh(t, "pin-h256")
		require.Equal(t, cll.HashSHA256, s256.Hash())
		require.True(t, s256.DefaultsToMMR01())

		s384 := openFresh384(t, "pin-h384")
		require.Equal(t, cll.HashSHA384, s384.Hash())
		require.True(t, s384.DefaultsToMMR01())

		err = f.Init("pin-h384")
		require.ErrorIs(t, err, cll.ErrUnsupported)
		require.ErrorContains(t, err, `log "pin-h384" is a sha384 log, not sha256`)

		err = f.InitWithHash("pin-h256", cll.HashSHA384)
		require.ErrorIs(t, err, cll.ErrUnsupported)
		require.ErrorContains(t, err, `log "pin-h256" is a sha256 log, not sha384`)

		_, err = f.OpenWithHash("pin-h384", cll.HashSHA256)
		require.ErrorIs(t, err, cll.ErrUnsupported)
		require.ErrorContains(t, err, `log "pin-h384" is a sha384 log, not sha256`)

		_, err = f.OpenWithHash("pin-h256", cll.HashSHA384)
		require.ErrorIs(t, err, cll.ErrUnsupported)
		require.ErrorContains(t, err, `log "pin-h256" is a sha256 log, not sha384`)

		// Same log ID present in both metadata tables.
		_, err = f.DB.ExecContext(t.Context(), `INSERT INTO cll_meta(log_id,state) SELECT 'pin-h384',state FROM cll_meta WHERE log_id='pin-h256'`)
		require.NoError(t, err)
		_, err = f.Open("pin-h384")
		require.ErrorIs(t, err, cll.ErrUnsupported)
		require.ErrorContains(t, err, `log "pin-h384" exists as both a sha256 and a sha384 log; open one with OpenWithHash`)
		require.NoError(t, f.Init("pin-h384"))
		require.NoError(t, f.InitWithHash("pin-h384", cll.HashSHA384))
		for _, h := range []cll.Hash{cll.HashSHA256, cll.HashSHA384} {
			s, err := f.OpenWithHash("pin-h384", h)
			require.NoError(t, err)
			require.Equal(t, h, s.Hash())
			require.NoError(t, s.Close())
		}
	})

	t.Run("lifecycle_gate_and_tx_rollback", func(t *testing.T) {
		ctx := t.Context()
		logID := "pin-lifecycle"
		store := openFresh(t, logID)
		tx, err := store.Begin(ctx)
		require.NoError(t, err)

		// Every store operation refuses with the exact open-transaction message.
		const openMsg = "a transaction is open on this store"
		_, err = store.Append(ctx, cll.AppendInput{Value: Value(1), AppendedAt: contractTime})
		require.ErrorIs(t, err, cll.ErrInvalid)
		require.ErrorContains(t, err, openMsg)
		_, err = store.GetEntry(ctx, Value(1))
		require.ErrorIs(t, err, cll.ErrInvalid)
		require.ErrorContains(t, err, openMsg)
		_, err = store.ScanEntries(ctx, 0, 1)
		require.ErrorIs(t, err, cll.ErrInvalid)
		require.ErrorContains(t, err, openMsg)
		_, err = store.EntryCount(ctx)
		require.ErrorIs(t, err, cll.ErrInvalid)
		require.ErrorContains(t, err, openMsg)
		_, err = store.LoadCLL(ctx)
		require.ErrorIs(t, err, cll.ErrInvalid)
		require.ErrorContains(t, err, openMsg)
		err = store.CommitCLL(ctx, 0, nil, cll.State{})
		require.ErrorIs(t, err, cll.ErrInvalid)
		require.ErrorContains(t, err, openMsg)
		_, err = store.PendingWitnesses(ctx, contractTime, 1)
		require.ErrorIs(t, err, cll.ErrInvalid)
		require.ErrorContains(t, err, openMsg)
		_, err = store.PendingWitnessesFor(ctx, "primary", contractTime, 1)
		require.ErrorIs(t, err, cll.ErrInvalid)
		require.ErrorContains(t, err, openMsg)
		_, err = store.GetWitness(ctx, "primary", 1)
		require.ErrorIs(t, err, cll.ErrInvalid)
		require.ErrorContains(t, err, openMsg)
		err = store.CommitWitness(ctx, 0, cll.WitnessState{})
		require.ErrorIs(t, err, cll.ErrInvalid)
		require.ErrorContains(t, err, openMsg)
		_, err = store.Begin(ctx)
		require.ErrorIs(t, err, cll.ErrInvalid)
		require.ErrorContains(t, err, openMsg)
		err = store.Close()
		require.ErrorIs(t, err, cll.ErrInvalid)
		require.ErrorContains(t, err, openMsg)

		// Rollback after Append + CommitCLL leaves all tables untouched.
		_, err = tx.Append(ctx, cll.AppendInput{Value: Value(1), AppendedAt: contractTime})
		require.NoError(t, err)
		node := Value(2)
		next := cll.State{
			Size: 1, IndexedSeq: 1, Nodes: [][]byte{node},
			Checkpoint: &cll.CheckpointState{Bytes: []byte("cp-1"), Size: 1, IndexedSeq: 1, Peaks: [][]byte{node}},
			Witnesses:  []cll.WitnessState{{WitnessID: "primary", CheckpointSize: 1, Checkpoint: []byte("cp-1"), NextAttemptAt: contractTime}},
		}
		require.NoError(t, tx.CommitCLL(ctx, 0, nil, next))
		require.NoError(t, tx.Rollback())
		require.Zero(t, countRows(t, "cll_entries", logID))
		require.Zero(t, countRows(t, "cll_nodes", logID))
		require.Zero(t, countRows(t, "cll_witnesses", logID))
		loaded, err := store.LoadCLL(ctx)
		require.NoError(t, err)
		require.Zero(t, loaded.Size)

		// Failed CommitCLL inside tx dooms tx; Commit rolls back earlier Append.
		tx2, err := store.Begin(ctx)
		require.NoError(t, err)
		_, err = tx2.Append(ctx, cll.AppendInput{Value: Value(1), AppendedAt: contractTime})
		require.NoError(t, err)
		require.ErrorIs(t, tx2.CommitCLL(ctx, 99, nil, next), cll.ErrContention)
		err = tx2.Commit()
		require.ErrorIs(t, err, cll.ErrInvalid)
		require.ErrorContains(t, err, "an operation failed; the transaction can only roll back")
		require.Zero(t, countRows(t, "cll_entries", logID))

		// Database-ended tx fails Commit with ErrContention and leaves store usable.
		tx3, err := store.Begin(ctx)
		require.NoError(t, err)
		_, err = tx3.Append(ctx, cll.AppendInput{Value: Value(1), AppendedAt: contractTime})
		require.NoError(t, err)
		_, err = tx3.Handle().ExecContext(ctx, "ROLLBACK")
		require.NoError(t, err)
		err = tx3.Commit()
		require.ErrorIs(t, err, cll.ErrContention)
		require.ErrorContains(t, err, "the database already ended the transaction")
		require.Zero(t, countRows(t, "cll_entries", logID))

		// Begin on deleted metadata fails with missing CLL metadata and releases gate.
		require.NoError(t, f.Init("pin-missing-meta"))
		missingStore, err := f.OpenUnvalidated("pin-missing-meta")
		require.NoError(t, err)
		_, err = f.DB.ExecContext(ctx, bind("DELETE FROM cll_meta WHERE log_id=?"), "pin-missing-meta")
		require.NoError(t, err)
		_, err = missingStore.Begin(ctx)
		require.ErrorIs(t, err, cll.ErrCorrupt)
		require.ErrorContains(t, err, "missing CLL metadata")
		require.NoError(t, missingStore.Close())

		// Close is idempotent and closes every method.
		require.NoError(t, store.Close())
		require.NoError(t, store.Close())
		_, err = store.EntryCount(ctx)
		require.ErrorIs(t, err, cll.ErrClosed)
		_, err = store.PendingWitnessesFor(ctx, "primary", contractTime, 1)
		require.ErrorIs(t, err, cll.ErrClosed)
		_, err = store.Begin(ctx)
		require.ErrorIs(t, err, cll.ErrClosed)
	})

	t.Run("entries_and_row_errors", func(t *testing.T) {
		ctx := t.Context()
		logID := "pin-entries"
		store := openFresh(t, logID)
		n, err := store.EntryCount(ctx)
		require.NoError(t, err)
		require.Zero(t, n)

		// Validation error messages.
		_, err = store.Append(ctx, cll.AppendInput{Value: []byte{1}, AppendedAt: contractTime})
		require.ErrorIs(t, err, cll.ErrInvalid)
		require.ErrorContains(t, err, "invalid append input")
		_, err = store.Append(ctx, cll.AppendInput{Value: Value(1), AppendedAt: time.UnixMilli(cll.MaxPortableUnixMillis).UTC().Add(time.Second)})
		require.ErrorIs(t, err, cll.ErrInvalid)
		require.ErrorContains(t, err, "invalid append input")
		_, err = store.GetEntry(ctx, []byte{1})
		require.ErrorIs(t, err, cll.ErrInvalid)
		require.ErrorContains(t, err, "entry value has wrong width")
		_, err = store.GetEntry(ctx, Value(9))
		require.ErrorIs(t, err, cll.ErrNotFound)
		for _, tc := range []struct {
			after uint64
			limit int
		}{
			{0, 0},
			{0, cll.MaxScanLimit + 1},
			{cll.MaxPortableInteger + 1, 1},
		} {
			_, err = store.ScanEntries(ctx, tc.after, tc.limit)
			require.ErrorIs(t, err, cll.ErrInvalid)
			require.ErrorContains(t, err, "invalid entry scan")
		}

		// Dense insert, idempotent hit, range scan pagination.
		t1 := contractTime.Add(456789 * time.Nanosecond)
		for _, b := range []byte{1, 2, 3} {
			res, err := store.Append(ctx, cll.AppendInput{Value: Value(b), AppendedAt: t1})
			require.NoError(t, err)
			require.Equal(t, cll.AppendInserted, res.Outcome)
			require.Equal(t, uint64(b), res.Entry.Seq)
		}
		dup, err := store.Append(ctx, cll.AppendInput{Value: Value(2), AppendedAt: contractTime.Add(time.Hour)})
		require.NoError(t, err)
		require.Equal(t, cll.AppendIdempotent, dup.Outcome)
		require.Equal(t, uint64(2), dup.Entry.Seq)
		require.Equal(t, contractTime, dup.Entry.AppendedAt)
		n, err = store.EntryCount(ctx)
		require.NoError(t, err)
		require.Equal(t, uint64(3), n)

		page1, err := store.ScanEntries(ctx, 0, 2)
		require.NoError(t, err)
		require.Len(t, page1, 2)
		require.Equal(t, uint64(1), page1[0].Seq)
		require.Equal(t, uint64(2), page1[1].Seq)
		page2, err := store.ScanEntries(ctx, 1, 2)
		require.NoError(t, err)
		require.Len(t, page2, 2)
		require.Equal(t, uint64(2), page2[0].Seq)
		require.Equal(t, uint64(3), page2[1].Seq)
		page3, err := store.ScanEntries(ctx, 3, 2)
		require.NoError(t, err)
		require.Empty(t, page3)

		// Corrupt stored timestamp on seq=2.
		_, err = f.DB.ExecContext(ctx, bind("UPDATE cll_entries SET appended_at='not-a-time' WHERE log_id=? AND seq=2"), logID)
		require.NoError(t, err)
		unval, err := f.OpenUnvalidated(logID)
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, unval.Close()) })
		_, err = unval.GetEntry(ctx, Value(2))
		require.ErrorIs(t, err, cll.ErrCorrupt)
		require.ErrorContains(t, err, "stored entry time is invalid")
		_, err = unval.Append(ctx, cll.AppendInput{Value: Value(2), AppendedAt: contractTime})
		require.ErrorIs(t, err, cll.ErrCorrupt)
		require.ErrorContains(t, err, "stored entry time is invalid")
		_, err = unval.ScanEntries(ctx, 0, 10)
		require.ErrorIs(t, err, cll.ErrCorrupt)
		require.ErrorContains(t, err, "stored entry time is invalid")

		// seq=0 error text pinned per store.
		require.NoError(t, f.Init("pin-seq-zero"))
		_, err = f.DB.ExecContext(ctx, bind("INSERT INTO cll_entries(log_id,seq,value,appended_at) VALUES(?,0,?,'2026-09-01T12:00:00.000Z')"), "pin-seq-zero", Value(7))
		require.NoError(t, err)
		seqZero, err := f.OpenUnvalidated("pin-seq-zero")
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, seqZero.Close()) })
		_, err = seqZero.EntryCount(ctx)
		require.ErrorIs(t, err, cll.ErrCorrupt)
		require.ErrorContains(t, err, f.LastSeqBadError)
		_, err = seqZero.Append(ctx, cll.AppendInput{Value: Value(8), AppendedAt: contractTime})
		require.ErrorIs(t, err, cll.ErrCorrupt)
		require.ErrorContains(t, err, f.LastSeqBadError)

		// SHA-384 entry round-trip and width checks.
		s384 := openFresh384(t, "pin-entries-384")
		v48 := pinVal(5, 48)
		res, err := s384.Append(ctx, cll.AppendInput{Value: v48, AppendedAt: contractTime})
		require.NoError(t, err)
		require.Equal(t, cll.AppendInserted, res.Outcome)
		require.Equal(t, uint64(1), res.Entry.Seq)
		res, err = s384.Append(ctx, cll.AppendInput{Value: v48, AppendedAt: contractTime})
		require.NoError(t, err)
		require.Equal(t, cll.AppendIdempotent, res.Outcome)
		got, err := s384.GetEntry(ctx, v48)
		require.NoError(t, err)
		require.Equal(t, v48, got.Value)
		scanned, err := s384.ScanEntries(ctx, 0, 10)
		require.NoError(t, err)
		require.Len(t, scanned, 1)
		n, err = s384.EntryCount(ctx)
		require.NoError(t, err)
		require.Equal(t, uint64(1), n)
		_, err = s384.Append(ctx, cll.AppendInput{Value: Value(5), AppendedAt: contractTime})
		require.ErrorIs(t, err, cll.ErrInvalid)
		require.ErrorContains(t, err, "invalid append input")
		_, err = s384.GetEntry(ctx, Value(5))
		require.ErrorIs(t, err, cll.ErrInvalid)
		require.ErrorContains(t, err, "entry value has wrong width")
	})

	t.Run("state_loading_committing_and_leaf_format", func(t *testing.T) {
		ctx := t.Context()

		// cll-02 leaf format stores plain "size".
		s02 := openFresh(t, "pin-state-cll02")
		_, err := s02.Append(ctx, cll.AppendInput{Value: Value(1), AppendedAt: contractTime})
		require.NoError(t, err)
		tree02, err := mmr.NewWithLeafFormat(nil, mmr.LeafFormatCLL02)
		require.NoError(t, err)
		_, err = tree02.Append(Value(1))
		require.NoError(t, err)
		peaks02, err := tree02.PeakHashesAt(tree02.Size())
		require.NoError(t, err)
		require.NoError(t, s02.CommitCLL(ctx, 0, nil, cll.State{
			Size: tree02.Size(), IndexedSeq: 1, Nodes: tree02.Nodes(),
			Checkpoint: &cll.CheckpointState{Bytes: []byte("cp02"), Size: tree02.Size(), IndexedSeq: 1, Peaks: peaks02},
		}))
		var raw02 []byte
		require.NoError(t, f.DB.QueryRowContext(ctx, bind("SELECT state FROM cll_meta WHERE log_id=?"), "pin-state-cll02").Scan(&raw02))
		var meta02 map[string]any
		require.NoError(t, json.Unmarshal(raw02, &meta02))
		require.Equal(t, "1", meta02["size"])
		require.NotContains(t, meta02, "leafSize")
		require.NotContains(t, meta02, "leaf")

		// mmr-profile-01 leaf format stores guarded metadata per dialect, and preserves existing witnesses.
		s01 := openFresh(t, "pin-state-mmr01")
		_, err = s01.Append(ctx, cll.AppendInput{Value: Value(1), AppendedAt: contractTime})
		require.NoError(t, err)
		tree01, err := mmr.NewWithLeafFormat(nil, mmr.LeafFormatMMR01)
		require.NoError(t, err)
		_, err = tree01.Append(Value(1))
		require.NoError(t, err)
		peaks01, err := tree01.PeakHashesAt(tree01.Size())
		require.NoError(t, err)
		w1 := cll.WitnessState{WitnessID: "alpha", CheckpointSize: 1, Checkpoint: []byte("cp01-1"), NextAttemptAt: contractTime}
		require.NoError(t, s01.CommitCLL(ctx, 0, nil, cll.State{
			Size: tree01.Size(), IndexedSeq: 1, Nodes: tree01.Nodes(),
			Checkpoint: &cll.CheckpointState{Bytes: []byte("cp01-1"), Size: tree01.Size(), IndexedSeq: 1, Peaks: peaks01},
			Witnesses:  []cll.WitnessState{w1},
		}))
		var raw01 []byte
		require.NoError(t, f.DB.QueryRowContext(ctx, bind("SELECT state FROM cll_meta WHERE log_id=?"), "pin-state-mmr01").Scan(&raw01))
		var meta01 map[string]any
		require.NoError(t, json.Unmarshal(raw01, &meta01))
		require.Equal(t, "mmr-profile-01", meta01["leaf"])
		if f.GuardedMetaFormat {
			require.Equal(t, "1", meta01["leafSize"])
			require.NotContains(t, meta01, "size")
		} else {
			require.Equal(t, "1", meta01["size"])
			require.NotContains(t, meta01, "leafSize")
		}

		// Advance witness attempts, then CommitCLL with entry 2 and a second witness.
		w1Upd, err := s01.GetWitness(ctx, "alpha", 1)
		require.NoError(t, err)
		w1Upd.Attempts = 1
		require.NoError(t, s01.CommitWitness(ctx, 0, w1Upd))
		_, err = s01.Append(ctx, cll.AppendInput{Value: Value(2), AppendedAt: contractTime})
		require.NoError(t, err)
		_, err = tree01.Append(Value(2))
		require.NoError(t, err)
		peaks01b, err := tree01.PeakHashesAt(tree01.Size())
		require.NoError(t, err)
		cur, err := s01.LoadCLL(ctx)
		require.NoError(t, err)
		w2 := cll.WitnessState{WitnessID: "beta", CheckpointSize: tree01.Size(), Checkpoint: []byte("cp01-2"), NextAttemptAt: contractTime}
		cur.Size = tree01.Size()
		cur.IndexedSeq = 2
		cur.Nodes = tree01.Nodes()
		cur.Checkpoint = &cll.CheckpointState{Bytes: []byte("cp01-2"), Size: tree01.Size(), IndexedSeq: 2, Peaks: peaks01b}
		cur.Witnesses = append(cur.Witnesses, w2)
		require.NoError(t, s01.CommitCLL(ctx, 1, []byte("cp01-1"), cur))
		after, err := s01.LoadCLL(ctx)
		require.NoError(t, err)
		require.Equal(t, uint64(3), after.Size)
		require.Len(t, after.Nodes, 3)
		require.Len(t, after.Witnesses, 2)
		w1Check, err := s01.GetWitness(ctx, "alpha", 1)
		require.NoError(t, err)
		require.Equal(t, uint32(1), w1Check.Attempts)

		// LoadCLL corruption pins via OpenUnvalidated.
		require.NoError(t, f.Init("pin-corrupt-nodes"))
		_, err = f.DB.ExecContext(ctx, bind("INSERT INTO cll_nodes(log_id,position,node) VALUES(?,5,?)"), "pin-corrupt-nodes", Value(9))
		require.NoError(t, err)
		badNodes, err := f.OpenUnvalidated("pin-corrupt-nodes")
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, badNodes.Close()) })
		_, err = badNodes.LoadCLL(ctx)
		require.ErrorIs(t, err, cll.ErrCorrupt)
		require.ErrorContains(t, err, "stored node positions are not dense")

		require.NoError(t, f.Init("pin-corrupt-meta-gone"))
		goneMeta, err := f.OpenUnvalidated("pin-corrupt-meta-gone")
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, goneMeta.Close()) })
		_, err = f.DB.ExecContext(ctx, bind("DELETE FROM cll_meta WHERE log_id=?"), "pin-corrupt-meta-gone")
		require.NoError(t, err)
		_, err = goneMeta.LoadCLL(ctx)
		require.ErrorIs(t, err, cll.ErrCorrupt)
		require.ErrorContains(t, err, "missing CLL metadata")

		require.NoError(t, f.Init("pin-corrupt-wit-json"))
		_, err = f.DB.ExecContext(ctx, bind("INSERT INTO cll_witnesses(log_id,witness_id,checkpoint_size,attempts,witness) VALUES(?,'w','1',0,'not-json')"), "pin-corrupt-wit-json")
		require.NoError(t, err)
		badWitJSON, err := f.OpenUnvalidated("pin-corrupt-wit-json")
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, badWitJSON.Close()) })
		_, err = badWitJSON.LoadCLL(ctx)
		require.ErrorIs(t, err, cll.ErrCorrupt)
		require.ErrorContains(t, err, "decode witness row:")

		// SHA-384 CommitCLL + LoadCLL.
		s384 := openFresh384(t, "pin-state-384")
		v48 := pinVal(4, 48)
		_, err = s384.Append(ctx, cll.AppendInput{Value: v48, AppendedAt: contractTime})
		require.NoError(t, err)
		tree384, err := mmr.NewWithHash(mmr.SHA384, nil)
		require.NoError(t, err)
		_, err = tree384.Append(v48)
		require.NoError(t, err)
		peaks384, err := tree384.PeakHashesAt(tree384.Size())
		require.NoError(t, err)
		w384 := cll.WitnessState{WitnessID: "cnsa-w", CheckpointSize: tree384.Size(), Checkpoint: []byte("cp384"), NextAttemptAt: contractTime}
		require.NoError(t, s384.CommitCLL(ctx, 0, nil, cll.State{
			Hash: cll.HashSHA384, Size: tree384.Size(), IndexedSeq: 1, Nodes: tree384.Nodes(),
			Checkpoint: &cll.CheckpointState{Bytes: []byte("cp384"), Size: tree384.Size(), IndexedSeq: 1, Peaks: peaks384},
			Witnesses:  []cll.WitnessState{w384},
		}))
		st384, err := s384.LoadCLL(ctx)
		require.NoError(t, err)
		require.Equal(t, cll.HashSHA384, st384.LogHash())
		require.Equal(t, uint64(1), st384.Size)
		require.Len(t, st384.Nodes[0], 48)
		require.Len(t, st384.Witnesses, 1)
	})

	t.Run("witness_queries_and_cas", func(t *testing.T) {
		ctx := t.Context()
		logID := "pin-witnesses"
		store := openFresh(t, logID)
		node1, node2, node3 := Value(1), Value(2), Value(3)
		wAlpha1 := cll.WitnessState{WitnessID: "alpha", CheckpointSize: 1, Checkpoint: []byte("cp1"), NextAttemptAt: contractTime}
		wBeta1 := cll.WitnessState{WitnessID: "beta", CheckpointSize: 1, Checkpoint: []byte("cp1"), NextAttemptAt: contractTime.Add(time.Second)}
		require.NoError(t, store.CommitCLL(ctx, 0, nil, cll.State{
			Size: 1, IndexedSeq: 1, Nodes: [][]byte{node1},
			Checkpoint: &cll.CheckpointState{Bytes: []byte("cp1"), Size: 1, IndexedSeq: 1, Peaks: [][]byte{node1}},
			Witnesses:  []cll.WitnessState{wBeta1, wAlpha1},
		}))
		cur, err := store.LoadCLL(ctx)
		require.NoError(t, err)
		wBeta3 := cll.WitnessState{WitnessID: "beta", CheckpointSize: 3, Checkpoint: []byte("cp3"), NextAttemptAt: contractTime.Add(2 * time.Second)}
		cur.Size = 3
		cur.IndexedSeq = 2
		cur.Nodes = [][]byte{node1, node2, node3}
		cur.Checkpoint = &cll.CheckpointState{Bytes: []byte("cp3"), Size: 3, IndexedSeq: 2, Peaks: [][]byte{node3}}
		cur.Witnesses = append(cur.Witnesses, wBeta3)
		require.NoError(t, store.CommitCLL(ctx, 1, []byte("cp1"), cur))

		// Pending ordering and filtering.
		allDue, err := store.PendingWitnesses(ctx, contractTime.Add(10*time.Second), 10)
		require.NoError(t, err)
		require.Len(t, allDue, 3)
		require.Equal(t, "alpha", allDue[0].WitnessID)
		require.Equal(t, uint64(1), allDue[0].CheckpointSize)
		require.Equal(t, "beta", allDue[1].WitnessID)
		require.Equal(t, uint64(1), allDue[1].CheckpointSize)
		require.Equal(t, "beta", allDue[2].WitnessID)
		require.Equal(t, uint64(3), allDue[2].CheckpointSize)

		oneDue, err := store.PendingWitnesses(ctx, contractTime.Add(10*time.Second), 1)
		require.NoError(t, err)
		require.Len(t, oneDue, 1)
		require.Equal(t, "alpha", oneDue[0].WitnessID)

		betaDue, err := store.PendingWitnessesFor(ctx, "beta", contractTime.Add(10*time.Second), 10)
		require.NoError(t, err)
		require.Len(t, betaDue, 2)
		require.Equal(t, uint64(1), betaDue[0].CheckpointSize)
		require.Equal(t, uint64(3), betaDue[1].CheckpointSize)

		// GetWitness error values and texts.
		_, err = store.GetWitness(ctx, "", 1)
		require.ErrorIs(t, err, cll.ErrInvalid)
		require.ErrorContains(t, err, "invalid witness key")
		_, err = store.GetWitness(ctx, "bad id", 1)
		require.ErrorIs(t, err, cll.ErrInvalid)
		require.ErrorContains(t, err, "invalid witness key")
		_, err = store.GetWitness(ctx, "alpha", 0)
		require.ErrorIs(t, err, cll.ErrInvalid)
		require.ErrorContains(t, err, "invalid witness key")
		_, err = store.GetWitness(ctx, "missing", 1)
		require.ErrorIs(t, err, cll.ErrNotFound)

		// CommitWitness CAS contention, invalid input, and success.
		got, err := store.GetWitness(ctx, "alpha", 1)
		require.NoError(t, err)
		missing := got
		missing.WitnessID = "no-such"
		missing.Attempts = 1
		err = store.CommitWitness(ctx, 0, missing)
		require.ErrorIs(t, err, cll.ErrContention)
		require.ErrorContains(t, err, "witness state changed")

		upd := got
		upd.Attempts = 1
		upd.LastError = "temporary"
		require.NoError(t, store.CommitWitness(ctx, 0, upd))
		// Stale expectedAttempts leaves the row untouched.
		stale := upd
		stale.Attempts = 2
		stale.LastError = "stale-write"
		require.ErrorIs(t, store.CommitWitness(ctx, 0, stale), cll.ErrContention)
		check, err := store.GetWitness(ctx, "alpha", 1)
		require.NoError(t, err)
		require.Equal(t, uint32(1), check.Attempts)
		require.Equal(t, "temporary", check.LastError)

		// Witness index-vs-JSON mismatch on GetWitness and CommitWitness.
		_, err = f.DB.ExecContext(ctx, bind("UPDATE cll_witnesses SET attempts=9 WHERE log_id=? AND witness_id='beta' AND checkpoint_size='3'"), logID)
		require.NoError(t, err)
		_, err = store.GetWitness(ctx, "beta", 3)
		require.ErrorIs(t, err, cll.ErrCorrupt)
		require.ErrorContains(t, err, "witness index disagrees with JSON")
		_, err = store.PendingWitnesses(ctx, contractTime.Add(10*time.Second), 10)
		require.ErrorIs(t, err, cll.ErrCorrupt)
		require.ErrorContains(t, err, "witness index disagrees with JSON")
		badBeta := wBeta3
		badBeta.Attempts = 10
		err = store.CommitWitness(ctx, 9, badBeta)
		require.ErrorIs(t, err, cll.ErrCorrupt)
		require.ErrorContains(t, err, "witness index disagrees with JSON")

		// SHA-384 GetWitness, CommitWitness, PendingWitnesses, and PendingWitnessesFor all work.
		s384, err := f.Open("pin-state-384")
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, s384.Close()) })
		gw384, err := s384.GetWitness(ctx, "cnsa-w", 1)
		require.NoError(t, err)
		gw384.Attempts = 1
		require.NoError(t, s384.CommitWitness(ctx, 0, gw384))
		gw384After, err := s384.GetWitness(ctx, "cnsa-w", 1)
		require.NoError(t, err)
		require.Equal(t, uint32(1), gw384After.Attempts)
		pending384, err := s384.PendingWitnesses(ctx, contractTime.Add(time.Hour), 10)
		require.NoError(t, err)
		require.Len(t, pending384, 1)
		require.Equal(t, "cnsa-w", pending384[0].WitnessID)
		require.Equal(t, uint32(1), pending384[0].Attempts)
		pending384For, err := s384.PendingWitnessesFor(ctx, "cnsa-w", contractTime.Add(time.Hour), 10)
		require.NoError(t, err)
		require.Len(t, pending384For, 1)
		require.Equal(t, "cnsa-w", pending384For[0].WitnessID)
		require.Equal(t, uint32(1), pending384For[0].Attempts)
	})

	t.Run("statement_order_and_rollback", func(t *testing.T) {
		ctx := t.Context()
		logID := "pin-stmt-order"
		store := openFresh(t, logID)
		readEvents, armWitnessFail := f.InstallOrderTriggers(t, logID)

		// Append writes cll_entries once; idempotent append writes nothing.
		_, err := store.Append(ctx, cll.AppendInput{Value: Value(1), AppendedAt: contractTime})
		require.NoError(t, err)
		_, err = store.Append(ctx, cll.AppendInput{Value: Value(1), AppendedAt: contractTime})
		require.NoError(t, err)
		require.Equal(t, []string{"entries:insert:1"}, readEvents())

		// CommitCLL writes cll_meta, then cll_nodes in ascending position order, then cll_witnesses.
		n0, n1, n2 := Value(10), Value(11), Value(12)
		w1 := cll.WitnessState{WitnessID: "primary", CheckpointSize: 1, Checkpoint: []byte("cp-1"), NextAttemptAt: contractTime}
		require.NoError(t, store.CommitCLL(ctx, 0, nil, cll.State{
			Size: 1, IndexedSeq: 1, Nodes: [][]byte{n0},
			Checkpoint: &cll.CheckpointState{Bytes: []byte("cp-1"), Size: 1, IndexedSeq: 1, Peaks: [][]byte{n0}},
			Witnesses:  []cll.WitnessState{w1},
		}))
		require.Equal(t, []string{
			"entries:insert:1",
			"meta:update",
			"nodes:insert:0",
			"witnesses:insert:primary:1",
		}, readEvents())

		// CommitWitness updates cll_witnesses; stale CAS writes nothing.
		gotW, err := store.GetWitness(ctx, "primary", 1)
		require.NoError(t, err)
		gotW.Attempts = 1
		require.NoError(t, store.CommitWitness(ctx, 0, gotW))
		staleW := gotW
		staleW.Attempts = 2
		require.ErrorIs(t, store.CommitWitness(ctx, 0, staleW), cll.ErrContention)
		require.Equal(t, []string{
			"entries:insert:1",
			"meta:update",
			"nodes:insert:0",
			"witnesses:insert:primary:1",
			"witnesses:update:primary:1:1",
		}, readEvents())

		// Inject a failure on the final INSERT INTO cll_witnesses inside CommitCLL:
		// earlier UPDATE cll_meta and INSERT INTO cll_nodes must roll back completely.
		var metaBefore []byte
		require.NoError(t, f.DB.QueryRowContext(ctx, bind("SELECT state FROM cll_meta WHERE log_id=?"), logID).Scan(&metaBefore))
		armWitnessFail(true)
		cur, err := store.LoadCLL(ctx)
		require.NoError(t, err)
		w2 := cll.WitnessState{WitnessID: "secondary", CheckpointSize: 3, Checkpoint: []byte("cp-2"), NextAttemptAt: contractTime}
		cur.Size = 3
		cur.IndexedSeq = 2
		cur.Nodes = [][]byte{n0, n1, n2}
		cur.Checkpoint = &cll.CheckpointState{Bytes: []byte("cp-2"), Size: 3, IndexedSeq: 2, Peaks: [][]byte{n2}}
		cur.Witnesses = append(cur.Witnesses, w2)
		err = store.CommitCLL(ctx, 1, []byte("cp-1"), cur)
		require.Error(t, err)
		armWitnessFail(false)

		var metaAfter []byte
		require.NoError(t, f.DB.QueryRowContext(ctx, bind("SELECT state FROM cll_meta WHERE log_id=?"), logID).Scan(&metaAfter))
		require.Equal(t, metaBefore, metaAfter, "failed CommitCLL must roll back cll_meta")
		require.Equal(t, 1, countRows(t, "cll_nodes", logID), "failed CommitCLL must roll back cll_nodes")
		require.Equal(t, 1, countRows(t, "cll_witnesses", logID), "failed CommitCLL must roll back cll_witnesses")

		// Subsequent CommitCLL without fault executes in exact ascending node order.
		require.NoError(t, store.CommitCLL(ctx, 1, []byte("cp-1"), cur))
		require.Equal(t, []string{
			"entries:insert:1",
			"meta:update",
			"nodes:insert:0",
			"witnesses:insert:primary:1",
			"witnesses:update:primary:1:1",
			"meta:update",
			"nodes:insert:1",
			"nodes:insert:2",
			"witnesses:insert:secondary:3",
		}, readEvents())
	})
}

// ReadOrderEvents reads all recorded op strings from test_stmt_log in id order.
func ReadOrderEvents(t *testing.T, db *sql.DB) []string {
	t.Helper()
	rows, err := db.QueryContext(t.Context(), "SELECT op FROM test_stmt_log ORDER BY id")
	require.NoError(t, err)
	defer func() { require.NoError(t, rows.Close()) }()
	var events []string
	for rows.Next() {
		var op string
		require.NoError(t, rows.Scan(&op))
		events = append(events, op)
	}
	require.NoError(t, rows.Err())
	return events
}
