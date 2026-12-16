package checkpoint_test

import (
	"crypto/mldsa"
	"crypto/sha512"
	"testing"
	"time"

	"github.com/action-state-group/checkpointed-local-log/go/checkpoint"
	"github.com/action-state-group/checkpointed-local-log/go/cll"
	"github.com/action-state-group/checkpointed-local-log/go/mmr"
	"github.com/action-state-group/checkpointed-local-log/go/store/memory"
	"github.com/stretchr/testify/require"
)

func appendSHA384Entries(t *testing.T, store cll.Backend, started time.Time, from, to int) {
	t.Helper()
	for n := from; n < to; n++ {
		digest := sha512.Sum384([]byte{byte(n)})
		_, err := store.Append(t.Context(), cll.AppendInput{Value: digest[:], AppendedAt: started.Add(time.Duration(n) * time.Second)})
		require.NoError(t, err)
	}
}

// The runner writes, reloads and extends a SHA-384 log: 48-byte entries, nodes
// and peaks, ML-DSA-87 CNSA 2.0 checkpoints, the second with a consistency
// proof, and a fresh runner over the same store continues the log.
func TestRunnerWritesReloadsAndExtendsAnMMRSHA384Log(t *testing.T) {
	store, err := memory.NewWithHash(cll.HashSHA384)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, store.Close()) })
	signer := mldsaSigner(t, mldsa.MLDSA87(), checkpoint.ProfileCNSA2)
	config := checkpoint.DefaultRunnerConfig("cnsa-log")
	config.Cadence.CadenceEntries = 1
	started := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)

	appendSHA384Entries(t, store, started, 0, 3)
	runner, err := checkpoint.NewRunner(config, store, signer)
	require.NoError(t, err)
	changed, err := runner.RunOnce(t.Context(), started.Add(time.Minute))
	require.NoError(t, err)
	require.True(t, changed)

	first, err := store.LoadCLL(t.Context())
	require.NoError(t, err)
	require.Equal(t, cll.HashSHA384, first.LogHash())
	require.NotNil(t, first.Checkpoint)
	for _, node := range first.Nodes {
		require.Len(t, node, 48)
	}
	record, err := checkpoint.ParseRecordWith(mmr.SHA384, first.Checkpoint.Bytes)
	require.NoError(t, err)
	require.Len(t, record.Root, 96)
	require.Nil(t, record.ConsistencyProof)
	trusted, err := signer.TrustedSigner("cnsa-log")
	require.NoError(t, err)
	require.NoError(t, record.VerifySignatureWith(trusted))

	// A new runner over the same store reloads the log and extends it.
	appendSHA384Entries(t, store, started, 3, 8)
	reloaded, err := checkpoint.NewRunner(config, store, signer)
	require.NoError(t, err)
	_, err = reloaded.RunOnce(t.Context(), started.Add(2*time.Minute))
	require.NoError(t, err)
	second, err := store.LoadCLL(t.Context())
	require.NoError(t, err)
	require.Greater(t, second.Size, first.Size)
	secondRecord, err := checkpoint.ParseRecordWith(mmr.SHA384, second.Checkpoint.Bytes)
	require.NoError(t, err)
	require.NotNil(t, secondRecord.ConsistencyProof)
	require.Equal(t, record.Root, secondRecord.PrevRoot)
	require.NoError(t, secondRecord.VerifySignatureWith(trusted))
	_, err = checkpoint.ParseRecord(second.Checkpoint.Bytes)
	require.True(t, checkpoint.IsSignatureError(err, "commitment-length"), "a SHA-256 reader refuses it: %v", err)

	// A 32-byte entry never enters the log.
	_, err = store.Append(t.Context(), cll.AppendInput{Value: make([]byte, 32), AppendedAt: started})
	require.ErrorIs(t, err, cll.ErrInvalid)
	require.ErrorContains(t, err, "sha384")
}

// Witness delivery reads only SHA-256 checkpoints, so a SHA-384 log's runner
// refuses witnesses instead of queueing rows that could never be delivered.
func TestRunnerRefusesWitnessesOnAnMMRSHA384Log(t *testing.T) {
	store, err := memory.NewWithHash(cll.HashSHA384)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, store.Close()) })
	config := checkpoint.DefaultRunnerConfig("cnsa-log")
	config.Cadence.CadenceEntries = 1
	config.WitnessIDs = []string{"anchor"}
	runner, err := checkpoint.NewRunner(config, store, mldsaSigner(t, mldsa.MLDSA87(), checkpoint.ProfileCNSA2))
	require.NoError(t, err)
	started := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	appendSHA384Entries(t, store, started, 0, 1)
	_, err = runner.RunOnce(t.Context(), started)
	require.ErrorIs(t, err, cll.ErrUnsupported)
	require.ErrorContains(t, err, `"sha384"`)
	state, err := store.LoadCLL(t.Context())
	require.NoError(t, err)
	require.Nil(t, state.Checkpoint)
}
