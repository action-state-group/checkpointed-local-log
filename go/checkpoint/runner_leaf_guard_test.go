package checkpoint_test

import (
	"bytes"
	"crypto/ed25519"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/action-state-group/checkpointed-local-log/go/checkpoint"
	"github.com/action-state-group/checkpointed-local-log/go/cll"
	"github.com/action-state-group/checkpointed-local-log/go/mmr"
	"github.com/action-state-group/checkpointed-local-log/go/store/jsonl"
	"github.com/action-state-group/checkpointed-local-log/go/store/sqlite"
	"github.com/stretchr/testify/require"
)

var guardTime = time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC)

// guardEntry appends entry seq and has the runner checkpoint it.
func guardEntry(t *testing.T, store cll.Backend, format mmr.LeafFormat, seq byte) {
	t.Helper()
	_, err := store.Append(t.Context(), cll.AppendInput{Value: bytes.Repeat([]byte{seq}, 32), AppendedAt: guardTime})
	require.NoError(t, err)
	signer, err := checkpoint.NewEd25519Signer(ed25519.NewKeyFromSeed(make([]byte, 32)))
	require.NoError(t, err)
	config := checkpoint.DefaultRunnerConfig("log")
	config.LeafFormat = format
	config.Cadence = checkpoint.Config{CadenceEntries: 1, CadenceAge: time.Hour}
	runner, err := checkpoint.NewRunner(config, store, signer)
	require.NoError(t, err)
	_, err = runner.RunOnce(t.Context(), guardTime)
	require.NoError(t, err)
}

func journalVersions(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	versions := ""
	for _, line := range bytes.Split(bytes.TrimSpace(data), []byte("\n")) {
		versions += string(line[len(`{"version":`)])
	}
	return versions
}

// A release that knows only the older leaf refuses a journal with a version it
// does not know, so a log in the newer format moves its journal to version 6
// with the commit of its first leaf. An older log stays at version 4.
func TestJournalOfANewerLogMovesToVersion6(t *testing.T) {
	for _, open := range []struct {
		name string
		open func(path string) (cll.Backend, error)
	}{
		{"plain", func(path string) (cll.Backend, error) { return jsonl.Open(path) }},
		{"indexed", func(path string) (cll.Backend, error) { return jsonl.OpenIndexed(path, path+".index") }},
	} {
		t.Run(open.name, func(t *testing.T) {
			for format, want := range map[mmr.LeafFormat]string{
				mmr.LeafFormatMMR01: "446666",
				mmr.LeafFormatCLL02: "444444",
			} {
				path := filepath.Join(t.TempDir(), "log.jsonl")
				require.NoError(t, jsonl.Init(path))
				store, err := open.open(path)
				require.NoError(t, err)
				guardEntry(t, store, format, 1)
				require.NoError(t, store.Close())
				store, err = open.open(path)
				require.NoError(t, err)
				guardEntry(t, store, mmr.LeafFormatCLL02, 2)
				_, err = store.Append(t.Context(), cll.AppendInput{Value: bytes.Repeat([]byte{3}, 32), AppendedAt: guardTime})
				require.NoError(t, err)
				require.NoError(t, store.Close())
				require.Equal(t, want, journalVersions(t, path), format)

				// Both readers accept what either wrote.
				for _, reader := range []func() (cll.Backend, error){
					func() (cll.Backend, error) { return jsonl.Open(path) },
					func() (cll.Backend, error) { return jsonl.OpenIndexed(path, path+".other") },
				} {
					store, err := reader()
					require.NoError(t, err)
					state, err := store.LoadCLL(t.Context())
					require.NoError(t, err)
					require.EqualValues(t, 2, state.IndexedSeq)
					require.NoError(t, store.Close())
				}
			}
		})
	}
}

// A journal go/v0.12.0 wrote in the newer format has version 4 throughout: it
// opens, and its next commit moves it.
func TestUnguardedNewerJournalMovesAtItsNextCommit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "log.jsonl")
	require.NoError(t, jsonl.Init(path))
	store, err := jsonl.Open(path)
	require.NoError(t, err)
	guardEntry(t, store, mmr.LeafFormatMMR01, 1)
	require.NoError(t, store.Close())
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(path, bytes.ReplaceAll(data, []byte(`{"version":6,`), []byte(`{"version":4,`)), 0o600))

	store, err = jsonl.Open(path)
	require.NoError(t, err)
	guardEntry(t, store, mmr.LeafFormatCLL02, 2)
	require.NoError(t, store.Close())
	require.Equal(t, "44446", journalVersions(t, path))
}

// An index that names another version than the journal's last line would have
// the next append write a line the journal cannot hold: it is rebuilt.
func TestIndexWithAnotherVersionIsRebuilt(t *testing.T) {
	for format, wrong := range map[mmr.LeafFormat]int{mmr.LeafFormatMMR01: 4, mmr.LeafFormatCLL02: 6} {
		path := filepath.Join(t.TempDir(), "log.jsonl")
		require.NoError(t, jsonl.Init(path))
		store, err := jsonl.OpenIndexed(path, path+".index")
		require.NoError(t, err)
		guardEntry(t, store, format, 1)
		require.NoError(t, store.Close())
		db, err := sql.Open("sqlite", path+".index")
		require.NoError(t, err)
		_, err = db.Exec("UPDATE meta SET journal_version=?", wrong)
		require.NoError(t, err)
		require.NoError(t, db.Close())

		store, err = jsonl.OpenIndexed(path, path+".index")
		require.NoError(t, err)
		guardEntry(t, store, format, 2)
		require.NoError(t, store.Close())
		reopened, err := jsonl.Open(path)
		require.NoError(t, err)
		require.NoError(t, reopened.Close())
	}
}

func TestJournalVersion6IsForANewerLogOnly(t *testing.T) {
	write := func(t *testing.T, format mmr.LeafFormat) (string, [][]byte) {
		path := filepath.Join(t.TempDir(), "log.jsonl")
		require.NoError(t, jsonl.Init(path))
		store, err := jsonl.Open(path)
		require.NoError(t, err)
		guardEntry(t, store, format, 1)
		guardEntry(t, store, format, 2)
		require.NoError(t, store.Close())
		data, err := os.ReadFile(path)
		require.NoError(t, err)
		return path, bytes.SplitAfter(data, []byte("\n"))
	}
	for _, test := range []struct {
		name     string
		format   mmr.LeafFormat
		line     int
		from, to string
	}{
		{"a version 6 commit in an older log", mmr.LeafFormatCLL02, 2, "4", "6"},
		{"version 6 before the first commit", mmr.LeafFormatMMR01, 1, "4", "6"},
		{"version 6 in the header", mmr.LeafFormatMMR01, 0, "4", "6"},
		{"version 4 after version 6", mmr.LeafFormatMMR01, 3, "6", "4"},
	} {
		t.Run(test.name, func(t *testing.T) {
			path, lines := write(t, test.format)
			lines[test.line] = bytes.Replace(lines[test.line], []byte(`{"version":`+test.from), []byte(`{"version":`+test.to), 1)
			changed := bytes.Join(lines, nil)
			require.NoError(t, os.WriteFile(path, changed, 0o600))
			_, err := jsonl.Open(path)
			require.ErrorIs(t, err, cll.ErrCorrupt)
			require.ErrorIs(t, jsonl.Init(path), cll.ErrCorrupt)
			after, err := os.ReadFile(path)
			require.NoError(t, err)
			require.Equal(t, changed, after)
		})
	}
}

// SQLite: the state of a newer log names its format, and the database refuses
// a state without the name, which is what an older release writes. An older
// log in the same database is not affected.
func TestSQLiteRefusesAStateThatDropsTheLeafFormat(t *testing.T) {
	for _, encoding := range []string{"UTF-8", "UTF-16le", "UTF-16be"} {
		t.Run(encoding, func(t *testing.T) { refusesADroppedLeafFormat(t, encoding) })
	}
}

func refusesADroppedLeafFormat(t *testing.T, encoding string) {
	path := filepath.Join(t.TempDir(), "log.db")
	application, err := sql.Open("sqlite", path)
	require.NoError(t, err)
	_, err = application.Exec("PRAGMA encoding='" + encoding + "'; CREATE TABLE application(id INTEGER)")
	require.NoError(t, err)
	require.NoError(t, application.Close())
	for id, format := range map[string]mmr.LeafFormat{"new": mmr.LeafFormatMMR01, "old": mmr.LeafFormatCLL02} {
		require.NoError(t, sqlite.Init(path, id))
		store, err := sqlite.Open(path, id)
		require.NoError(t, err)
		guardEntry(t, store, format, 1)
		guardEntry(t, store, mmr.LeafFormatCLL02, 2)
		require.NoError(t, store.Close())
	}
	db, err := sql.Open("sqlite", path)
	require.NoError(t, err)
	defer func() { require.NoError(t, db.Close()) }()
	for id, want := range map[string]bool{"new": true, "old": false} {
		var state []byte
		require.NoError(t, db.QueryRow("SELECT state FROM cll_meta WHERE log_id=?", id).Scan(&state))
		const leaf = `,"leaf":"mmr-profile-01"}`
		require.Equal(t, want, bytes.HasSuffix(state, []byte(leaf)), string(state))
		without := bytes.Replace(state, []byte(leaf), []byte("}"), 1)
		_, err = db.Exec("UPDATE cll_meta SET state=? WHERE log_id=?", without, id)
		if want {
			require.ErrorContains(t, err, "mmr-profile-01 leaf format")
		} else {
			require.NoError(t, err, fmt.Sprintf("log %s", id))
		}
	}
}
