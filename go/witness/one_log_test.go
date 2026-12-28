// SPDX-License-Identifier: Apache-2.0

package witness

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/action-state-group/checkpointed-local-log/go/checkpoint"
	"github.com/action-state-group/checkpointed-local-log/go/cll"
	"github.com/action-state-group/checkpointed-local-log/go/store/memory"
)

type queueStore struct{ rows []cll.WitnessState }

func (s *queueStore) PendingWitnesses(context.Context, time.Time, int) ([]cll.WitnessState, error) {
	return s.rows, nil
}

func (s *queueStore) PendingWitnessesFor(context.Context, string, time.Time, int) ([]cll.WitnessState, error) {
	var due []cll.WitnessState
	for _, row := range s.rows {
		if row.Receipt == nil && !row.Permanent {
			due = append(due, row)
		}
	}
	return due, nil
}

func (s *queueStore) GetWitness(context.Context, string, uint64) (cll.WitnessState, error) {
	return cll.WitnessState{}, cll.ErrNotFound
}

func (s *queueStore) CommitWitness(_ context.Context, _ uint32, next cll.WitnessState) error {
	for i := range s.rows {
		if s.rows[i].CheckpointSize == next.CheckpointSize {
			s.rows[i] = next
		}
	}
	return nil
}

func queuedRow(t *testing.T, logID string, entries int, now time.Time) cll.WitnessState {
	t.Helper()
	store := memory.New()
	t.Cleanup(func() { require.NoError(t, store.Close()) })
	for i := range entries {
		_, err := store.Append(t.Context(), cll.AppendInput{Value: bytes.Repeat([]byte{byte(i + 1)}, cll.EntryBytes), AppendedAt: now})
		require.NoError(t, err)
	}
	_, private, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	signer, err := checkpoint.NewEd25519Signer(private)
	require.NoError(t, err)
	config := checkpoint.DefaultRunnerConfig(logID)
	config.Cadence.CadenceEntries = 1
	config.WitnessIDs = []string{"anchor"}
	runner, err := checkpoint.NewRunner(config, store, signer)
	require.NoError(t, err)
	_, err = runner.RunOnce(t.Context(), now)
	require.NoError(t, err)
	state, err := store.LoadCLL(t.Context())
	require.NoError(t, err)
	require.Len(t, state.Witnesses, 1)
	return state.Witnesses[0]
}

// A queue holds one log (#516): a checkpoint of another log is not sent and
// stays retryable.
func TestDeliveryRunnerSendsOneLogsCheckpoints(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Millisecond)
	tampered := queuedRow(t, "log-b", 1, now)
	tampered.Checkpoint[len(tampered.Checkpoint)-1] ^= 1
	// log-a's second row is under another key: still the same log.
	store := &queueStore{rows: []cll.WitnessState{
		tampered, queuedRow(t, "log-a", 2, now), queuedRow(t, "log-b", 3, now), queuedRow(t, "log-a", 4, now),
	}}
	receipt := Receipt{Bytes: []byte("receipt"), EntryHashScheme: EntryHashSchemeCheckpointDigest, TreeSize: 1}
	runner, err := NewDeliveryRunner(DefaultDeliveryConfig(), store,
		map[string]Submitter{"anchor": fakeSubmitter{receipt: receipt}},
		map[string]Verifier{"anchor": fakeVerifier{}})
	require.NoError(t, err)
	completed, err := runner.RunOnce(t.Context(), now.Add(time.Second), 4)
	require.NoError(t, err)
	require.Equal(t, 2, completed)
	require.True(t, store.rows[0].Permanent)
	require.NotNil(t, store.rows[1].Receipt)
	require.NotNil(t, store.rows[3].Receipt)
	completed, err = runner.RunOnce(t.Context(), now.Add(2*time.Hour), 4)
	require.NoError(t, err)
	require.Zero(t, completed)
	other := store.rows[2]
	require.Nil(t, other.Receipt)
	require.False(t, other.Permanent)
	require.Equal(t, uint32(2), other.Attempts)
	require.Contains(t, other.LastError, "another log")
}
