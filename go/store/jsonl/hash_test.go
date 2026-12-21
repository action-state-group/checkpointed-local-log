package jsonl

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/action-state-group/checkpointed-local-log/go/cll"
	"github.com/stretchr/testify/require"
)

func TestSHA256JournalHeaderStaysVersion4(t *testing.T) {
	path := filepath.Join(t.TempDir(), "log.jsonl")
	require.NoError(t, Init(path))
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, "{\"version\":4,\"type\":\"cll.init\"}\n", string(data))
}

func TestSHA384JournalIsVersion5AndReadsItsHashBack(t *testing.T) {
	path := filepath.Join(t.TempDir(), "log.jsonl")
	require.NoError(t, InitWithHash(path, cll.HashSHA384))
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, "{\"version\":5,\"type\":\"cll.init\",\"hash\":\"sha384\"}\n", string(data))

	store, err := Open(path)
	require.NoError(t, err)
	value := bytes.Repeat([]byte{7}, 48)
	_, err = store.Append(t.Context(), cll.AppendInput{Value: value, AppendedAt: time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)})
	require.NoError(t, err)
	_, err = store.Append(t.Context(), cll.AppendInput{Value: bytes.Repeat([]byte{7}, 32), AppendedAt: time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)})
	require.ErrorIs(t, err, cll.ErrInvalid)
	require.ErrorContains(t, err, "sha384")
	require.NoError(t, store.Close())

	// Reopened, the hash comes from the journal; Init and InitWithHash agree.
	require.NoError(t, Init(path))
	require.NoError(t, InitWithHash(path, cll.HashSHA384))
	store, err = Open(path)
	require.NoError(t, err)
	state, err := store.LoadCLL(t.Context())
	require.NoError(t, err)
	require.Equal(t, cll.HashSHA384, state.LogHash())
	entry, err := store.GetEntry(t.Context(), value)
	require.NoError(t, err)
	require.Equal(t, uint64(1), entry.Seq)
	require.NoError(t, store.Close())

	// Every event carries version 5.
	data, err = os.ReadFile(path)
	require.NoError(t, err)
	for _, line := range bytes.Split(bytes.TrimSpace(data), []byte("\n")) {
		require.Contains(t, string(line), `"version":5`)
	}
}

// A journal's hash is fixed when it is created: asking for the other one
// names the hash found and leaves the file as it was.
func TestInitWithAnotherHashRefusesAndLeavesTheJournal(t *testing.T) {
	for _, test := range []struct{ created, asked cll.Hash }{
		{cll.HashSHA384, cll.HashSHA256}, {cll.HashSHA256, cll.HashSHA384},
	} {
		path := filepath.Join(t.TempDir(), "log.jsonl")
		require.NoError(t, InitWithHash(path, test.created))
		before, err := os.ReadFile(path)
		require.NoError(t, err)
		err = InitWithHash(path, test.asked)
		require.ErrorIs(t, err, cll.ErrUnsupported)
		require.ErrorContains(t, err, string(test.created))
		after, err := os.ReadFile(path)
		require.NoError(t, err)
		require.Equal(t, before, after)
	}
}

func TestVersion5JournalHeaderRules(t *testing.T) {
	for _, test := range []struct {
		name, header string
		is           error
		contains     string
	}{
		{"no hash", `{"version":5,"type":"cll.init"}`, cll.ErrCorrupt, "must name its log hash"},
		{"sha256 in version 5", `{"version":5,"type":"cll.init","hash":"sha256"}`, cll.ErrCorrupt, "version 4"},
		{"hash in version 4", `{"version":4,"type":"cll.init","hash":"sha384"}`, cll.ErrCorrupt, "version 4"},
		{"unknown hash", `{"version":5,"type":"cll.init","hash":"sha512"}`, cll.ErrUnsupported, `"sha512"`},
		{"version 6", `{"version":6,"type":"cll.init","hash":"sha384"}`, cll.ErrCorrupt, "version"},
	} {
		t.Run(test.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "log.jsonl")
			require.NoError(t, os.WriteFile(path, []byte(test.header+"\n"), 0o640))
			_, err := Open(path)
			require.ErrorIs(t, err, test.is)
			require.ErrorContains(t, err, test.contains)
			data, err := os.ReadFile(path)
			require.NoError(t, err)
			require.Equal(t, test.header+"\n", string(data), "the journal is not changed")
		})
	}
}

// Asking for the other hash refuses before replay repairs a torn tail.
func TestInitWithAnotherHashLeavesATornTailAlone(t *testing.T) {
	for _, test := range []struct{ created, asked cll.Hash }{
		{cll.HashSHA384, cll.HashSHA256}, {cll.HashSHA256, cll.HashSHA384},
	} {
		path := filepath.Join(t.TempDir(), "log.jsonl")
		require.NoError(t, InitWithHash(path, test.created))
		file, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
		require.NoError(t, err)
		_, err = file.WriteString(`{"version":`)
		require.NoError(t, err)
		require.NoError(t, file.Close())
		before, err := os.ReadFile(path)
		require.NoError(t, err)
		require.ErrorIs(t, InitWithHash(path, test.asked), cll.ErrUnsupported)
		after, err := os.ReadFile(path)
		require.NoError(t, err)
		require.Equal(t, before, after)
	}
}

func TestJournalHeaderHashFieldIsPresenceChecked(t *testing.T) {
	path := filepath.Join(t.TempDir(), "log.jsonl")
	header := "{\"version\":4,\"type\":\"cll.init\",\"hash\":null}\n"
	require.NoError(t, os.WriteFile(path, []byte(header), 0o640))
	_, err := Open(path)
	require.ErrorIs(t, err, cll.ErrCorrupt)
}
