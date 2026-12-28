// Package storetest contains the shared behavioral contract for every backend.
package storetest

import (
	"bytes"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/action-state-group/checkpointed-local-log/go/cll"
	"github.com/stretchr/testify/require"
)

var contractTime = time.Date(2026, 9, 1, 12, 0, 0, 0, time.UTC)

func Value(value byte) []byte { return bytes.Repeat([]byte{value}, cll.EntryBytes) }

func storeHash(store cll.Backend) cll.Hash {
	if h, ok := store.(interface{ Hash() cll.Hash }); ok {
		return h.Hash().Normalize()
	}
	return cll.HashSHA256
}

func valueFor(hash cll.Hash, value byte) []byte {
	return bytes.Repeat([]byte{value}, hash.Width())
}

// Run exercises the complete portable contract against one fresh backend.
func Run(t *testing.T, store cll.Backend) {
	t.Helper()
	ctx := t.Context()
	hash := storeHash(store)
	stateHash := hash.Canonical()
	width := hash.Width()
	val := func(b byte) []byte { return valueFor(hash, b) }
	otherWidth := 48
	if width == 48 {
		otherWidth = 32
	}
	observedTime := contractTime.Add(123456789 * time.Nanosecond)
	normalizedTime := contractTime.Add(123 * time.Millisecond)

	var wait sync.WaitGroup
	results := make(chan cll.AppendResult, 2)
	errorsOut := make(chan error, 2)
	inputValues := [][]byte{val(1), val(2)}
	for _, value := range inputValues {
		wait.Add(1)
		go func(value []byte) {
			defer wait.Done()
			result, err := store.Append(ctx, cll.AppendInput{Value: value, AppendedAt: observedTime})
			results <- result
			errorsOut <- err
		}(value)
	}
	wait.Wait()
	close(results)
	close(errorsOut)
	for err := range errorsOut {
		require.NoError(t, err)
	}
	sequences := map[uint64]bool{}
	for result := range results {
		sequences[result.Entry.Seq] = true
	}
	require.Equal(t, map[uint64]bool{1: true, 2: true}, sequences)
	inputValues[0][0] = 97

	if counter, ok := store.(cll.EntryCounter); ok {
		count, err := counter.EntryCount(ctx)
		require.NoError(t, err)
		require.Equal(t, uint64(2), count)
	}

	duplicate, err := store.Append(ctx, cll.AppendInput{Value: val(1), AppendedAt: contractTime.Add(10 * time.Second)})
	require.NoError(t, err)
	require.Equal(t, cll.AppendIdempotent, duplicate.Outcome)
	require.Equal(t, normalizedTime, duplicate.Entry.AppendedAt)

	entries, err := store.ScanEntries(ctx, 0, 2)
	require.NoError(t, err)
	require.Len(t, entries, 2)
	entries[0].Value[0] = 99
	stored, err := store.GetEntry(ctx, val(1))
	require.NoError(t, err)
	require.Equal(t, byte(1), stored.Value[0])
	stored.Value[0] = 98
	storedAgain, err := store.GetEntry(ctx, val(1))
	require.NoError(t, err)
	require.Equal(t, byte(1), storedAgain.Value[0])

	callerValue := val(1)
	appended, err := store.Append(ctx, cll.AppendInput{Value: callerValue, AppendedAt: contractTime})
	require.NoError(t, err)
	callerValue[0] = 97
	appended.Entry.Value[0] = 97
	storedCallerValue, err := store.GetEntry(ctx, val(1))
	require.NoError(t, err)
	require.Equal(t, byte(1), storedCallerValue.Value[0])

	_, err = store.Append(ctx, cll.AppendInput{Value: []byte{1}, AppendedAt: contractTime})
	require.ErrorIs(t, err, cll.ErrInvalid)
	_, err = store.Append(ctx, cll.AppendInput{Value: bytes.Repeat([]byte{1}, otherWidth), AppendedAt: contractTime})
	require.ErrorIs(t, err, cll.ErrInvalid)
	_, err = store.GetEntry(ctx, bytes.Repeat([]byte{1}, otherWidth))
	require.ErrorIs(t, err, cll.ErrInvalid)
	_, err = store.ScanEntries(ctx, 0, 0)
	require.ErrorIs(t, err, cll.ErrInvalid)
	_, err = store.ScanEntries(ctx, 0, cll.MaxScanLimit+1)
	require.ErrorIs(t, err, cll.ErrInvalid)
	_, err = store.GetEntry(ctx, val(9))
	require.ErrorIs(t, err, cll.ErrNotFound)

	node := val(3)
	checkpoint := []byte("checkpoint")
	pending := cll.WitnessState{WitnessID: "primary", CheckpointSize: 1, Checkpoint: checkpoint, NextAttemptAt: contractTime}
	invalidMMR := cll.State{Hash: stateHash, Size: 2, Nodes: [][]byte{val(3), val(4)}, IndexedSeq: 1}
	err = store.CommitCLL(ctx, 0, nil, invalidMMR)
	require.ErrorIs(t, err, cll.ErrInvalid)
	next := cll.State{Hash: stateHash, Size: 1, Nodes: [][]byte{node}, IndexedSeq: 1, Checkpoint: &cll.CheckpointState{Bytes: checkpoint, Size: 1, IndexedSeq: 1, Peaks: [][]byte{node}}, Witnesses: []cll.WitnessState{pending}}
	require.NoError(t, store.CommitCLL(ctx, 0, nil, next))

	next.Nodes[0][0] = 88
	next.Checkpoint.Bytes[0] = 'x'
	node = val(3)
	checkpoint = []byte("checkpoint")

	state, err := store.LoadCLL(ctx)
	require.NoError(t, err)
	require.Equal(t, hash, state.LogHash())
	require.Equal(t, uint64(1), state.IndexedSeq)
	require.Equal(t, checkpoint, state.Checkpoint.Bytes)
	state.Nodes[0][0] = 88
	state.Witnesses[0].Checkpoint[0] = 88
	unchanged, err := store.LoadCLL(ctx)
	require.NoError(t, err)
	require.Equal(t, byte(3), unchanged.Nodes[0][0])
	require.Equal(t, byte('c'), unchanged.Witnesses[0].Checkpoint[0])

	pendingRows, err := store.PendingWitnesses(ctx, contractTime, 1)
	require.NoError(t, err)
	require.Len(t, pendingRows, 1)
	pendingRows[0].Checkpoint[0] = 'x'
	persistedPending, err := store.GetWitness(ctx, "primary", 1)
	require.NoError(t, err)
	require.Equal(t, byte('c'), persistedPending.Checkpoint[0])
	pendingRows, err = store.PendingWitnesses(ctx, contractTime, 1)
	require.NoError(t, err)
	_, err = store.PendingWitnesses(ctx, contractTime, cll.MaxWitnesses+1)
	require.ErrorIs(t, err, cll.ErrInvalid)

	pendingForRows, err := store.PendingWitnessesFor(ctx, "primary", contractTime, 1)
	require.NoError(t, err)
	require.Len(t, pendingForRows, 1)
	require.Equal(t, "primary", pendingForRows[0].WitnessID)
	pendingForRows[0].Checkpoint[0] = 'x'
	persistedPending, err = store.GetWitness(ctx, "primary", 1)
	require.NoError(t, err)
	require.Equal(t, byte('c'), persistedPending.Checkpoint[0])
	absentForRows, err := store.PendingWitnessesFor(ctx, "absent", contractTime, 1)
	require.NoError(t, err)
	require.Empty(t, absentForRows)
	_, err = store.PendingWitnessesFor(ctx, "bad id", contractTime, 1)
	require.ErrorIs(t, err, cll.ErrInvalid)
	_, err = store.PendingWitnessesFor(ctx, "primary", contractTime, cll.MaxWitnesses+1)
	require.ErrorIs(t, err, cll.ErrInvalid)
	witness := pendingRows[0]
	witness.Attempts = 1
	witness.NextAttemptAt = contractTime.Add(time.Minute)
	require.NoError(t, store.CommitWitness(ctx, 0, witness))
	storedWitness, err := store.GetWitness(ctx, "primary", 1)
	require.NoError(t, err)
	require.Equal(t, uint32(1), storedWitness.Attempts)
	storedWitness.Checkpoint[0] = 'x'
	storedWitness, err = store.GetWitness(ctx, "primary", 1)
	require.NoError(t, err)
	require.Equal(t, byte('c'), storedWitness.Checkpoint[0])
	oversizedReason := storedWitness
	oversizedReason.Attempts++
	oversizedReason.LastError = strings.Repeat("x", cll.MaxReasonBytes+1)
	err = store.CommitWitness(ctx, storedWitness.Attempts, oversizedReason)
	require.ErrorIs(t, err, cll.ErrInvalid)
	oversizedReceipt := storedWitness
	oversizedReceipt.Attempts++
	oversizedReceipt.Receipt = &cll.WitnessReceiptState{Bytes: make([]byte, cll.MaxWitnessResponseBytes+1)}
	err = store.CommitWitness(ctx, storedWitness.Attempts, oversizedReceipt)
	require.ErrorIs(t, err, cll.ErrInvalid)

	second := cll.WitnessState{WitnessID: "secondary", CheckpointSize: 1, Checkpoint: checkpoint, NextAttemptAt: contractTime}
	stale := unchanged
	stale.Witnesses = append(stale.Witnesses, second)
	require.NoError(t, store.CommitCLL(ctx, stale.Size, stale.Checkpoint.Bytes, stale))
	storedWitness, err = store.GetWitness(ctx, "primary", 1)
	require.NoError(t, err)
	require.Equal(t, uint32(1), storedWitness.Attempts, "CommitCLL must preserve the current witness row")
	leafIndex, treeSize := int64(0), int64(1)
	withReceipt := storedWitness
	withReceipt.Attempts++
	withReceipt.Receipt = &cll.WitnessReceiptState{Bytes: []byte("receipt"), LeafIndex: &leafIndex, TreeSize: &treeSize}
	require.NoError(t, store.CommitWitness(ctx, storedWitness.Attempts, withReceipt))
	withReceipt.Receipt.Bytes[0] = 'x'
	*withReceipt.Receipt.LeafIndex = 9
	storedReceipt, err := store.GetWitness(ctx, "primary", 1)
	require.NoError(t, err)
	require.NotNil(t, storedReceipt.Receipt)
	require.NotNil(t, storedReceipt.Receipt.LeafIndex)
	require.Equal(t, []byte("receipt"), storedReceipt.Receipt.Bytes)
	require.Equal(t, int64(0), *storedReceipt.Receipt.LeafIndex)
	storedReceipt.Receipt.Bytes[0] = 'x'
	storedReceipt, err = store.GetWitness(ctx, "primary", 1)
	require.NoError(t, err)
	require.NotNil(t, storedReceipt.Receipt)
	require.Equal(t, []byte("receipt"), storedReceipt.Receipt.Bytes)

	// Marks: a witness row new to CommitCLL is stamped with the current version;
	// a caller sets and reads marks without touching LastError.
	secondRow, err := store.GetWitness(ctx, "secondary", 1)
	require.NoError(t, err)
	require.Equal(t, cll.WitnessMarksVersion, secondRow.Marks.Version)
	require.Empty(t, secondRow.Marks.Names)
	tipRoot := strings.Repeat("ab", width)
	timedOut := contractTime.Add(5 * time.Second)
	timedOutInput := timedOut
	marked := secondRow
	marked.Attempts++
	marked.LastError = "cause text"
	marked.Marks = cll.WitnessMarks{
		Names: []string{"timed-out", "answered"}, HTTPStatus: 503,
		Tip: &cll.WitnessTip{Size: 0, Root: tipRoot}, TimedOutAt: &timedOutInput, Reason: "not re-anchored",
	}
	require.NoError(t, store.CommitWitness(ctx, secondRow.Attempts, marked))
	marked.Marks.Names[0] = "mutated"
	marked.Marks.Tip.Root = "mutated"
	*marked.Marks.TimedOutAt = contractTime
	secondRow, err = store.GetWitness(ctx, "secondary", 1)
	require.NoError(t, err)
	require.Equal(t, "cause text", secondRow.LastError)
	require.Equal(t, cll.WitnessMarks{
		Version: cll.WitnessMarksVersion, Names: []string{"answered", "timed-out"}, HTTPStatus: 503,
		Tip: &cll.WitnessTip{Size: 0, Root: tipRoot}, TimedOutAt: &timedOut, Reason: "not re-anchored",
	}, secondRow.Marks)
	secondRow.Marks.Names[0] = "mutated"
	secondRow.Marks.Tip.Size = 9
	again, err := store.GetWitness(ctx, "secondary", 1)
	require.NoError(t, err)
	require.Equal(t, []string{"answered", "timed-out"}, again.Marks.Names)
	require.Equal(t, uint64(0), again.Marks.Tip.Size)
	for name, change := range map[string]func(*cll.WitnessMarks){
		"duplicate name":  func(m *cll.WitnessMarks) { m.Names = []string{"a", "a"} },
		"nine names":      func(m *cll.WitnessMarks) { m.Names = strings.Split("a,b,c,d,e,f,g,h,i", ",") },
		"bad identifier":  func(m *cll.WitnessMarks) { m.Names = []string{"bad name"} },
		"status 99":       func(m *cll.WitnessMarks) { m.HTTPStatus = 99 },
		"status 600":      func(m *cll.WitnessMarks) { m.HTTPStatus = 600 },
		"short root":      func(m *cll.WitnessMarks) { m.Tip = &cll.WitnessTip{Root: strings.Repeat("a", width*2-2)} },
		"other hash root": func(m *cll.WitnessMarks) { m.Tip = &cll.WitnessTip{Root: strings.Repeat("a", otherWidth*2)} },
		"uppercase root":  func(m *cll.WitnessMarks) { m.Tip = &cll.WitnessTip{Root: strings.Repeat("A", width*2)} },
		"long reason":     func(m *cll.WitnessMarks) { m.Reason = strings.Repeat("x", cll.MaxMarksReasonBytes+1) },
		"future version":  func(m *cll.WitnessMarks) { m.Version = cll.WitnessMarksVersion + 1 },
	} {
		bad := again
		bad.Attempts++
		bad.Marks = cll.WitnessMarks{}
		change(&bad.Marks)
		require.ErrorIs(t, store.CommitWitness(ctx, again.Attempts, bad), cll.ErrInvalid, name)
	}
	err = store.CommitWitness(ctx, 0, cll.WitnessState{WitnessID: "missing", CheckpointSize: 1, Checkpoint: checkpoint, NextAttemptAt: contractTime})
	require.ErrorIs(t, err, cll.ErrContention)
	// Validation precedes the stored-row lookup.
	err = store.CommitWitness(ctx, 0, cll.WitnessState{WitnessID: "missing", CheckpointSize: 1, Checkpoint: checkpoint, NextAttemptAt: contractTime, LastError: strings.Repeat("x", cll.MaxReasonBytes+1)})
	require.ErrorIs(t, err, cll.ErrInvalid)
	err = store.CommitCLL(ctx, 0, nil, unchanged)
	require.ErrorIs(t, err, cll.ErrContention)
	invalid := unchanged
	invalid.Nodes = append(invalid.Nodes, []byte{1})
	invalid.Size++
	err = store.CommitCLL(ctx, unchanged.Size, unchanged.Checkpoint.Bytes, invalid)
	require.ErrorIs(t, err, cll.ErrInvalid)

	current, err := store.LoadCLL(ctx)
	require.NoError(t, err)
	forward := current
	forward.Nodes = append(append([][]byte(nil), current.Nodes...), val(4), val(5))
	forward.Size = 3
	forward.IndexedSeq = 2
	forward.Checkpoint = &cll.CheckpointState{Bytes: []byte("checkpoint-2"), Size: 3, IndexedSeq: 2, Peaks: [][]byte{val(5)}}
	require.NoError(t, store.CommitCLL(ctx, current.Size, current.Checkpoint.Bytes, forward))

	badPrefix, err := store.LoadCLL(ctx)
	require.NoError(t, err)
	badPrefix.Nodes[0][0] = 99
	err = store.CommitCLL(ctx, badPrefix.Size, badPrefix.Checkpoint.Bytes, badPrefix)
	require.ErrorIs(t, err, cll.ErrInvalid)

	removedCheckpoint, err := store.LoadCLL(ctx)
	require.NoError(t, err)
	removedCheckpoint.Checkpoint = nil
	err = store.CommitCLL(ctx, removedCheckpoint.Size, []byte("checkpoint-2"), removedCheckpoint)
	require.ErrorIs(t, err, cll.ErrContention)

	backwardCheckpoint, err := store.LoadCLL(ctx)
	require.NoError(t, err)
	backwardCheckpoint.Checkpoint = &cll.CheckpointState{Bytes: []byte("checkpoint"), Size: 1, IndexedSeq: 1, Peaks: [][]byte{val(3)}}
	err = store.CommitCLL(ctx, backwardCheckpoint.Size, []byte("checkpoint-2"), backwardCheckpoint)
	require.ErrorIs(t, err, cll.ErrContention)

	changedCheckpoint, err := store.LoadCLL(ctx)
	require.NoError(t, err)
	changedCheckpoint.Checkpoint.Bytes = []byte("changed")
	err = store.CommitCLL(ctx, changedCheckpoint.Size, []byte("checkpoint-2"), changedCheckpoint)
	require.ErrorIs(t, err, cll.ErrContention)

	oversizedCheckpoint, err := store.LoadCLL(ctx)
	require.NoError(t, err)
	oversizedCheckpoint.Checkpoint.Bytes = make([]byte, cll.MaxCheckpointBytes+1)
	err = store.CommitCLL(ctx, oversizedCheckpoint.Size, []byte("checkpoint-2"), oversizedCheckpoint)
	require.ErrorIs(t, err, cll.ErrInvalid)

	require.NoError(t, store.Close())
	require.NoError(t, store.Close())
	_, err = store.ScanEntries(ctx, 0, 1)
	require.ErrorIs(t, err, cll.ErrClosed)
	_, err = store.ScanEntries(ctx, cll.MaxPortableInteger+1, 0)
	require.ErrorIs(t, err, cll.ErrClosed)
	_, err = store.GetEntry(ctx, []byte{1})
	require.ErrorIs(t, err, cll.ErrClosed)
	_, err = store.GetWitness(ctx, "", 0)
	require.ErrorIs(t, err, cll.ErrClosed)
	_, err = store.LoadCLL(ctx)
	require.ErrorIs(t, err, cll.ErrClosed)
	err = store.CommitCLL(ctx, 0, nil, cll.State{Size: 2})
	require.ErrorIs(t, err, cll.ErrClosed)
	_, err = store.PendingWitnesses(ctx, time.Time{}, 0)
	require.ErrorIs(t, err, cll.ErrClosed)
	_, err = store.PendingWitnessesFor(ctx, "primary", time.Time{}, 0)
	require.ErrorIs(t, err, cll.ErrClosed)
	if counter, ok := store.(cll.EntryCounter); ok {
		_, err = counter.EntryCount(ctx)
		require.ErrorIs(t, err, cll.ErrClosed)
	}
	err = store.CommitWitness(ctx, 0, cll.WitnessState{})
	require.ErrorIs(t, err, cll.ErrClosed)
	_, err = store.Append(ctx, cll.AppendInput{Value: val(8), AppendedAt: contractTime})
	require.ErrorIs(t, err, cll.ErrClosed)
}

// CrossHandle verifies dense allocation and shared visibility across handles.
func CrossHandle(t *testing.T, first, second cll.Backend) {
	t.Helper()
	ctx := t.Context()
	hash := storeHash(first)
	var wait sync.WaitGroup
	results := make(chan cll.AppendResult, 2)
	errs := make(chan error, 2)
	for index, store := range []cll.Backend{first, second} {
		wait.Add(1)
		go func(index int, store cll.Backend) {
			defer wait.Done()
			result, err := store.Append(ctx, cll.AppendInput{Value: valueFor(hash, byte(index+3)), AppendedAt: contractTime})
			results <- result
			errs <- err
		}(index, store)
	}
	wait.Wait()
	close(results)
	close(errs)
	for err := range errs {
		require.NoError(t, err)
	}
	sequences := map[uint64]bool{}
	for result := range results {
		sequences[result.Entry.Seq] = true
	}
	require.Equal(t, map[uint64]bool{1: true, 2: true}, sequences)
	for _, store := range []cll.Backend{first, second} {
		entries, err := store.ScanEntries(ctx, 0, 10)
		require.NoError(t, err)
		require.Len(t, entries, 2)
	}
}
