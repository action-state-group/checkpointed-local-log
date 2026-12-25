// SPDX-License-Identifier: Apache-2.0

package checkpoint_test

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"encoding/hex"
	"testing"
	"time"

	"github.com/action-state-group/checkpointed-local-log/go/checkpoint"
	"github.com/action-state-group/checkpointed-local-log/go/cll"
	"github.com/action-state-group/checkpointed-local-log/go/mmr"
	"github.com/action-state-group/checkpointed-local-log/go/store/jsonl"
	"github.com/action-state-group/checkpointed-local-log/go/store/memory"
	"github.com/action-state-group/checkpointed-local-log/go/store/mysql"
	"github.com/action-state-group/checkpointed-local-log/go/store/postgres"
	"github.com/action-state-group/checkpointed-local-log/go/store/sqlite"
	"github.com/stretchr/testify/require"
)

// A new log is indexed with the MMR profile -01 leaf: leaf 0 of the entry
// SHA-256("content-1") is the profile's Appendix A known answer.
func TestRunnerWritesProfile01LeafByDefault(t *testing.T) {
	store, signer := runnerFixture(t)
	entry, err := hex.DecodeString("1ef0ae7bbe4ce6c99ab744fe8c27582178d69c660538ef6a4b201cf5a944e17a")
	require.NoError(t, err)
	started := time.Date(2026, 9, 2, 12, 0, 0, 0, time.UTC)
	_, err = store.Append(t.Context(), cll.AppendInput{Value: entry, AppendedAt: started})
	require.NoError(t, err)
	config := checkpoint.DefaultRunnerConfig("generic-log")
	config.Cadence.CadenceEntries = 1
	runner, err := checkpoint.NewRunner(config, store, signer)
	require.NoError(t, err)
	_, err = runner.RunOnce(t.Context(), started)
	require.NoError(t, err)
	state, err := store.LoadCLL(t.Context())
	require.NoError(t, err)
	require.Equal(t, "60221d6ea9c3744053e7d4d82925dfef8c95e2dc23b89a19000b83a020a34823", hex.EncodeToString(state.Nodes[0]))
	require.NotNil(t, state.Checkpoint)
}

// A log indexed before the -01 leaf became the default (its leaves are
// SHA-256(0x00 || entry)) still opens: a runner with the default
// configuration continues it with -02 leaves, checkpoints it, and rereads and
// verifies that checkpoint on its next pass. No existing node changes.
func TestRunnerContinuesAPre01LogInItsOwnLeafFormat(t *testing.T) {
	store, signer := runnerFixture(t)
	started := time.Date(2026, 9, 2, 12, 0, 0, 0, time.UTC)
	appendEntries(t, store, started, 2)

	legacyConfig := checkpoint.DefaultRunnerConfig("generic-log")
	legacyConfig.Cadence.CadenceEntries = 2
	legacyConfig.LeafFormat = mmr.LeafFormatCLL02
	legacy, err := checkpoint.NewRunner(legacyConfig, store, signer)
	require.NoError(t, err)
	_, err = legacy.RunOnce(t.Context(), started)
	require.NoError(t, err)
	before, err := store.LoadCLL(t.Context())
	require.NoError(t, err)
	require.NotNil(t, before.Checkpoint)

	appendEntriesFrom(t, store, started.Add(time.Minute), 3, 3)
	config := checkpoint.DefaultRunnerConfig("generic-log")
	config.Cadence.CadenceEntries = 3
	runner, err := checkpoint.NewRunner(config, store, signer)
	require.NoError(t, err)
	changed, err := runner.RunOnce(t.Context(), started.Add(2*time.Minute))
	require.NoError(t, err)
	require.True(t, changed)
	after, err := store.LoadCLL(t.Context())
	require.NoError(t, err)
	require.Equal(t, uint64(5), after.IndexedSeq)
	require.NotNil(t, after.Checkpoint)
	require.Equal(t, before.Nodes, after.Nodes[:len(before.Nodes)])

	// Every node is the -02 log of the same five entries.
	want, err := mmr.NewWithLeafFormat(nil, mmr.LeafFormatCLL02)
	require.NoError(t, err)
	for number := 1; number <= 5; number++ {
		_, err := want.Append(bytes.Repeat([]byte{byte(number)}, cll.EntryBytes))
		require.NoError(t, err)
	}
	require.Equal(t, want.Nodes(), after.Nodes)

	record, err := checkpoint.ParseRecord(after.Checkpoint.Bytes)
	require.NoError(t, err)
	require.Equal(t, after.Checkpoint.Size, record.MMRSize)
	require.Equal(t, before.Checkpoint.Size, record.PrevSize)

	// A fresh runner rereads the stored checkpoint, verifies it, and has
	// nothing to do.
	reopened, err := checkpoint.NewRunner(config, store, signer)
	require.NoError(t, err)
	changed, err = reopened.RunOnce(t.Context(), started.Add(3*time.Minute))
	require.NoError(t, err)
	require.False(t, changed)
}

// A log whose leaf 0 is entry 1 under neither leaf format is corrupt.
func TestRunnerRefusesALogWhoseLeaf0MatchesNoLeafFormat(t *testing.T) {
	store, signer := runnerFixture(t)
	started := time.Date(2026, 9, 2, 12, 0, 0, 0, time.UTC)
	appendEntries(t, store, started, 1)
	config := checkpoint.DefaultRunnerConfig("generic-log")
	config.Cadence.CadenceEntries = 1
	runner, err := checkpoint.NewRunner(config, store, signer)
	require.NoError(t, err)
	_, err = runner.RunOnce(t.Context(), started)
	require.NoError(t, err)
	appendEntriesFrom(t, store, started.Add(time.Minute), 2, 1)

	runner, err = checkpoint.NewRunner(config, otherEntryStore{CheckpointStore: store}, signer)
	require.NoError(t, err)
	_, err = runner.RunOnce(t.Context(), started.Add(2*time.Minute))
	require.ErrorIs(t, err, cll.ErrCorrupt)
	require.ErrorContains(t, err, "leaf 0")
}

func TestNewRunnerRefusesAnUnknownLeafFormat(t *testing.T) {
	store, signer := runnerFixture(t)
	config := checkpoint.DefaultRunnerConfig("generic-log")
	config.LeafFormat = mmr.LeafFormat("cll-03")
	_, err := checkpoint.NewRunner(config, store, signer)
	require.ErrorIs(t, err, cll.ErrInvalid)
}

// otherEntryStore serves entry 1 with a value its leaf 0 was not built from.
type otherEntryStore struct{ cll.CheckpointStore }

func (s otherEntryStore) ScanEntries(ctx context.Context, after uint64, limit int) ([]cll.Entry, error) {
	entries, err := s.CheckpointStore.ScanEntries(ctx, after, limit)
	if err == nil && after == 0 && len(entries) > 0 {
		entries[0].Value = bytes.Repeat([]byte{0xee}, cll.EntryBytes)
	}
	return entries, err
}

// An MMR_SHA384 log has the -01 leaf only: a runner configured for cll-02
// refuses it and writes nothing.
func TestRunnerRefusesCLL02LeafOnSHA384Log(t *testing.T) {
	store, err := memory.NewWithHash(cll.HashSHA384)
	require.NoError(t, err)
	started := time.Date(2026, 9, 2, 12, 0, 0, 0, time.UTC)
	_, err = store.Append(t.Context(), cll.AppendInput{Value: bytes.Repeat([]byte{1}, 48), AppendedAt: started})
	require.NoError(t, err)
	config := checkpoint.DefaultRunnerConfig("generic-log")
	config.LeafFormat = mmr.LeafFormatCLL02
	runner, err := checkpoint.NewRunner(config, store, mldsaSigner(t, mldsa.MLDSA87(), checkpoint.ProfileCNSA2))
	require.NoError(t, err)
	_, err = runner.RunOnce(t.Context(), started)
	require.ErrorIs(t, err, cll.ErrInvalid)
	require.ErrorContains(t, err, "leaf")
	state, err := store.LoadCLL(t.Context())
	require.NoError(t, err)
	require.Empty(t, state.Nodes)
}

// A wrapper that does not pass DefaultsToMMR01 on writes the leaf every
// release can read, and so do the stores that cannot keep an older release out.
func TestAStoreThatDeclaresNothingGetsTheCLL02Leaf(t *testing.T) {
	store, signer := runnerFixture(t)
	started := time.Date(2026, 9, 2, 12, 0, 0, 0, time.UTC)
	value := bytes.Repeat([]byte{1}, cll.EntryBytes)
	_, err := store.Append(t.Context(), cll.AppendInput{Value: value, AppendedAt: started})
	require.NoError(t, err)
	wrapper := struct{ cll.CheckpointStore }{store}
	runner, err := checkpoint.NewRunner(checkpoint.DefaultRunnerConfig("generic-log"), wrapper, signer)
	require.NoError(t, err)
	_, err = runner.RunOnce(t.Context(), started)
	require.NoError(t, err)
	state, err := store.LoadCLL(t.Context())
	require.NoError(t, err)
	format, err := mmr.DetectLeafFormat(state.Nodes[0], value)
	require.NoError(t, err)
	require.Equal(t, mmr.LeafFormatCLL02, format)

	for _, declaring := range []any{&memory.Store{}, &jsonl.Store{}, &jsonl.Indexed{}, &sqlite.Store{}} {
		declared, ok := declaring.(interface{ DefaultsToMMR01() bool })
		require.True(t, ok && declared.DefaultsToMMR01(), "%T", declaring)
	}
	for _, silent := range []any{&mysql.Store{}, &postgres.Store{}} {
		_, declares := silent.(interface{ DefaultsToMMR01() bool })
		require.False(t, declares, "%T", silent)
	}
}
