package jsonl

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/action-state-group/checkpointed-local-log/go/cll"
	"github.com/action-state-group/checkpointed-local-log/go/internal/storetest"
	"github.com/stretchr/testify/require"
)

func indexedPaths(t *testing.T) (journal, index string) {
	t.Helper()
	journal = filepath.Join(t.TempDir(), "cll.jsonl")
	require.NoError(t, Init(journal))
	return journal, journal + ".index"
}

func value(n uint64) []byte {
	sum := sha256.Sum256(binary.BigEndian.AppendUint64(nil, n))
	return sum[:]
}

func appendIndexed(t *testing.T, store cll.Backend, from, to uint64) {
	t.Helper()
	for n := from; n <= to; n++ {
		result, err := store.Append(t.Context(), cll.AppendInput{Value: value(n), AppendedAt: time.Unix(int64(n), 0)})
		require.NoError(t, err)
		require.Equal(t, n, result.Entry.Seq)
		require.Equal(t, cll.AppendInserted, result.Outcome)
	}
}

// sameAsReplay requires the indexed store to answer what the full replay of
// the same journal answers.
func sameAsReplay(t *testing.T, journal, index string) {
	t.Helper()
	full, err := Open(journal)
	require.NoError(t, err)
	entries, err := full.ScanEntries(t.Context(), 0, cll.MaxScanLimit)
	require.NoError(t, err)
	state, err := full.LoadCLL(t.Context())
	require.NoError(t, err)
	require.NoError(t, full.Close())

	store, err := OpenIndexed(journal, index)
	require.NoError(t, err)
	defer func() { require.NoError(t, store.Close()) }()
	got, err := store.ScanEntries(t.Context(), 0, cll.MaxScanLimit)
	require.NoError(t, err)
	require.Equal(t, entries, got)
	count, err := store.EntryCount(t.Context())
	require.NoError(t, err)
	require.Equal(t, uint64(len(entries)), count)
	gotState, err := store.LoadCLL(t.Context())
	require.NoError(t, err)
	require.Equal(t, state, gotState)
	latest, err := store.LatestCheckpoint(t.Context())
	require.NoError(t, err)
	require.Equal(t, state.Checkpoint, latest)
}

func TestIndexedContract(t *testing.T) {
	journal, index := indexedPaths(t)
	store, err := OpenIndexed(journal, index)
	require.NoError(t, err)
	_, err = OpenIndexed(journal, index)
	require.ErrorIs(t, err, cll.ErrContention)
	storetest.Run(t, store)
	sameAsReplay(t, journal, index)
}

func TestIndexedAppendIsIdempotentAcrossReopen(t *testing.T) {
	journal, index := indexedPaths(t)
	store, err := OpenIndexed(journal, index)
	require.NoError(t, err)
	appendIndexed(t, store, 1, 3)
	require.NoError(t, store.Close())

	store, err = OpenIndexed(journal, index)
	require.NoError(t, err)
	again, err := store.Append(t.Context(), cll.AppendInput{Value: value(2), AppendedAt: time.Unix(9, 0)})
	require.NoError(t, err)
	require.Equal(t, cll.AppendIdempotent, again.Outcome)
	require.Equal(t, uint64(2), again.Entry.Seq)
	entry, err := store.GetEntry(t.Context(), value(3))
	require.NoError(t, err)
	require.Equal(t, uint64(3), entry.Seq)
	_, err = store.GetEntry(t.Context(), value(4))
	require.ErrorIs(t, err, cll.ErrNotFound)
	require.NoError(t, store.Close())
	require.NoError(t, store.Close())
	_, err = store.EntryCount(t.Context())
	require.ErrorIs(t, err, cll.ErrClosed)
	sameAsReplay(t, journal, index)
}

// Entries another writer appended, without the index, are applied to it.
func TestIndexedAppliesTheTail(t *testing.T) {
	journal, index := indexedPaths(t)
	store, err := OpenIndexed(journal, index)
	require.NoError(t, err)
	appendIndexed(t, store, 1, 2)
	require.NoError(t, store.Close())
	plain, err := Open(journal)
	require.NoError(t, err)
	appendIndexed(t, plain, 3, 5)
	require.NoError(t, plain.Close())
	sameAsReplay(t, journal, index)
}

// An open reads the covered lines' last one only: an earlier line that no
// longer replays goes unnoticed until the full replay.
func TestIndexedDoesNotReadOldLines(t *testing.T) {
	journal, index := indexedPaths(t)
	store, err := OpenIndexed(journal, index)
	require.NoError(t, err)
	appendIndexed(t, store, 1, 3)
	require.NoError(t, store.Close())

	data, err := os.ReadFile(journal)
	require.NoError(t, err)
	changed := bytes.Replace(data, []byte(`"entry.append"`), []byte(`"entry.appenx"`), 1)
	require.NoError(t, os.WriteFile(journal, changed, 0o600))
	_, err = Open(journal)
	require.ErrorIs(t, err, cll.ErrCorrupt)
	store, err = OpenIndexed(journal, index)
	require.NoError(t, err)
	require.NoError(t, store.Close())
	require.NoError(t, os.Remove(index))
	_, err = OpenIndexed(journal, index)
	require.ErrorIs(t, err, cll.ErrCorrupt)
}

func TestIndexedRebuildsAStaleIndex(t *testing.T) {
	for name, damage := range map[string]func(t *testing.T, journal, index string){
		"deleted": func(t *testing.T, _, index string) { require.NoError(t, os.Remove(index)) },
		"garbage": func(t *testing.T, _, index string) {
			require.NoError(t, os.WriteFile(index, []byte("not a database"), 0o600))
		},
		"journal truncated": func(t *testing.T, journal, _ string) {
			data, err := os.ReadFile(journal)
			require.NoError(t, err)
			cut := bytes.LastIndexByte(data[:len(data)-1], '\n') + 1
			require.NoError(t, os.WriteFile(journal, data[:cut], 0o600))
		},
		"last line replaced": func(t *testing.T, journal, index string) {
			other := filepath.Join(t.TempDir(), "other.jsonl")
			require.NoError(t, Init(other))
			log, err := Open(other)
			require.NoError(t, err)
			appendIndexed(t, log, 1, 2)
			_, err = log.Append(t.Context(), cll.AppendInput{Value: value(99), AppendedAt: time.Unix(3, 0)})
			require.NoError(t, err)
			require.NoError(t, log.Close())
			data, err := os.ReadFile(other)
			require.NoError(t, err)
			require.NoError(t, os.WriteFile(journal, data, 0o600))
		},
	} {
		t.Run(name, func(t *testing.T) {
			journal, index := indexedPaths(t)
			store, err := OpenIndexed(journal, index)
			require.NoError(t, err)
			appendIndexed(t, store, 1, 3)
			require.NoError(t, store.Close())
			damage(t, journal, index)
			sameAsReplay(t, journal, index)
		})
	}
}

func TestIndexedRefusesTornAndMissingJournals(t *testing.T) {
	journal, index := indexedPaths(t)
	_, err := OpenIndexed(filepath.Join(t.TempDir(), "absent"), index)
	require.ErrorIs(t, err, os.ErrNotExist)
	store, err := OpenIndexed(journal, index)
	require.NoError(t, err)
	require.NoError(t, store.Close())
	file, err := os.OpenFile(journal, os.O_APPEND|os.O_WRONLY, 0)
	require.NoError(t, err)
	_, err = file.WriteString("{torn")
	require.NoError(t, err)
	require.NoError(t, file.Close())
	_, err = OpenIndexed(journal, index)
	require.ErrorIs(t, err, cll.ErrCorrupt)
}

func TestIndexedRefusesAnIndexThatIsTheJournal(t *testing.T) {
	journal, _ := indexedPaths(t)
	before, err := os.ReadFile(journal)
	require.NoError(t, err)
	link := journal + ".link"
	require.NoError(t, os.Link(journal, link))
	for _, index := range []string{journal, link} {
		_, err = OpenIndexed(journal, index)
		require.ErrorIs(t, err, cll.ErrInvalid)
	}
	// The journal under one of the index's derived names.
	derived := filepath.Join(t.TempDir(), "i")
	require.NoError(t, os.Link(journal, derived+".new"))
	_, err = OpenIndexed(journal, derived)
	require.ErrorIs(t, err, cll.ErrInvalid)
	// SQLite deletes a -journal file beside its database.
	derived = filepath.Join(t.TempDir(), "j")
	require.NoError(t, os.Link(journal, derived+"-journal"))
	_, err = OpenIndexed(journal, derived)
	require.ErrorIs(t, err, cll.ErrInvalid)
	derived = filepath.Join(t.TempDir(), "l")
	require.NoError(t, os.Symlink(derived+".real", derived))
	_, err = OpenIndexed(journal, derived)
	require.ErrorIs(t, err, cll.ErrInvalid)
	after, err := os.ReadFile(journal)
	require.NoError(t, err)
	require.Equal(t, before, after)
}

func TestIndexedIndexBelongsToOneJournal(t *testing.T) {
	first, index := indexedPaths(t)
	second, _ := indexedPaths(t)
	a, err := OpenIndexed(first, index)
	require.NoError(t, err)
	_, err = OpenIndexed(second, index)
	require.ErrorIs(t, err, cll.ErrContention)
	appendIndexed(t, a, 1, 1)
	require.NoError(t, a.Close())
	b, err := OpenIndexed(second, index)
	require.NoError(t, err)
	_, err = b.GetEntry(t.Context(), value(1))
	require.ErrorIs(t, err, cll.ErrNotFound)
	require.NoError(t, b.Close())
}

func TestIndexedRebuildsAWrongCount(t *testing.T) {
	for _, count := range []int{0, 7} {
		journal, index := indexedPaths(t)
		store, err := OpenIndexed(journal, index)
		require.NoError(t, err)
		appendIndexed(t, store, 1, 3)
		_, err = store.db.Exec("UPDATE meta SET entries=?", count)
		require.NoError(t, err)
		require.NoError(t, store.Close())
		store, err = OpenIndexed(journal, index)
		require.NoError(t, err)
		appendIndexed(t, store, 4, 4)
		require.NoError(t, store.Close())
		sameAsReplay(t, journal, index)
	}
}

// The tail passes the checks the full replay makes of each line.
func TestIndexedTailLineChecks(t *testing.T) {
	for name, damage := range map[string]func([]byte) []byte{
		"oversized": func(line []byte) []byte {
			return append(append([]byte("{"), bytes.Repeat([]byte(" "), cll.MaxJournalEventBytes)...), line[1:]...)
		},
		"header of another type": func(line []byte) []byte {
			return append([]byte("{\"v\":\"bad\","), line[1:]...)
		},
		"invalid UTF-8": func(line []byte) []byte {
			return append([]byte("{\"x\":\"\xff\","), line[1:]...)
		},
	} {
		t.Run(name, func(t *testing.T) {
			journal, index := indexedPaths(t)
			store, err := OpenIndexed(journal, index)
			require.NoError(t, err)
			appendIndexed(t, store, 1, 1)
			require.NoError(t, store.Close())
			covered, err := os.ReadFile(journal)
			require.NoError(t, err)
			plain, err := Open(journal)
			require.NoError(t, err)
			appendIndexed(t, plain, 2, 2)
			require.NoError(t, plain.Close())
			data, err := os.ReadFile(journal)
			require.NoError(t, err)
			require.NoError(t, os.WriteFile(journal, append(covered, damage(data[len(covered):])...), 0o600))
			_, err = Open(journal)
			require.ErrorIs(t, err, cll.ErrCorrupt)
			_, err = OpenIndexed(journal, index)
			require.ErrorIs(t, err, cll.ErrCorrupt)
		})
	}
}

// An event the journal holds and the index refused closes the store; the next
// open applies it once.
func TestIndexedRecoversAFailedIndexWrite(t *testing.T) {
	journal, index := indexedPaths(t)
	store, err := OpenIndexed(journal, index)
	require.NoError(t, err)
	appendIndexed(t, store, 1, 1)
	_, err = store.db.Exec("CREATE TRIGGER refuse BEFORE INSERT ON entries BEGIN SELECT RAISE(ABORT,'refused'); END")
	require.NoError(t, err)
	input := cll.AppendInput{Value: value(2), AppendedAt: time.Unix(2, 0)}
	_, err = store.Append(t.Context(), input)
	require.ErrorContains(t, err, "not indexed")
	_, err = store.Append(t.Context(), input)
	require.ErrorIs(t, err, cll.ErrClosed)

	store, err = OpenIndexed(journal, index)
	require.NoError(t, err)
	again, err := store.Append(t.Context(), input)
	require.NoError(t, err)
	require.Equal(t, cll.AppendIdempotent, again.Outcome)
	require.NoError(t, store.Close())
	sameAsReplay(t, journal, index)
}

func TestIndexedRefusesAnIndexReachedThroughALink(t *testing.T) {
	journal, _ := indexedPaths(t)
	directory := filepath.Dir(journal)
	require.NoError(t, os.Mkdir(filepath.Join(directory, "sub"), 0o700))
	link := filepath.Join(t.TempDir(), "link")
	require.NoError(t, os.Symlink(filepath.Join(directory, "sub"), link))
	_, err := OpenIndexed(journal, link+"/../"+filepath.Base(journal))
	require.ErrorIs(t, err, cll.ErrInvalid)
	_, err = os.Stat(journal)
	require.NoError(t, err)
}

// A commit the index refused is in the journal: the next open has it.
func TestIndexedRecoversAFailedCommit(t *testing.T) {
	journal, index := indexedPaths(t)
	store, err := OpenIndexed(journal, index)
	require.NoError(t, err)
	_, err = store.db.Exec("CREATE TRIGGER refuse BEFORE UPDATE ON meta BEGIN SELECT RAISE(ABORT,'refused'); END")
	require.NoError(t, err)
	node := value(1)
	row := cll.WitnessState{WitnessID: "w", CheckpointSize: 1, Checkpoint: []byte("cp"), NextAttemptAt: time.Unix(1, 0).UTC()}
	state := cll.State{Size: 1, Nodes: [][]byte{node}, IndexedSeq: 1, Checkpoint: &cll.CheckpointState{Bytes: []byte("cp"), Size: 1, IndexedSeq: 1, Peaks: [][]byte{node}}, Witnesses: []cll.WitnessState{row}}
	require.ErrorContains(t, store.CommitCLL(t.Context(), 0, nil, state), "not indexed")
	sameAsReplay(t, journal, index)

	store, err = OpenIndexed(journal, index)
	require.NoError(t, err)
	_, err = store.db.Exec("CREATE TRIGGER refuse BEFORE UPDATE ON meta BEGIN SELECT RAISE(ABORT,'refused'); END")
	require.NoError(t, err)
	row, err = store.GetWitness(t.Context(), "w", 1)
	require.NoError(t, err)
	next := row
	next.Attempts++
	require.ErrorContains(t, store.CommitWitness(t.Context(), row.Attempts, next), "not indexed")
	sameAsReplay(t, journal, index)
}
