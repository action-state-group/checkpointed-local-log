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
	return append([]cll.WitnessState(nil), s.rows...), nil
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
	store := &queueStore{rows: []cll.WitnessState{queuedRow(t, "log-a", 1, now), queuedRow(t, "log-b", 2, now)}}
	receipt := Receipt{Bytes: []byte("receipt"), EntryHashScheme: EntryHashSchemeCheckpointDigest, TreeSize: 1}
	runner, err := NewDeliveryRunner(DefaultDeliveryConfig(), store,
		map[string]Submitter{"anchor": fakeSubmitter{receipt: receipt}},
		map[string]Verifier{"anchor": fakeVerifier{}})
	require.NoError(t, err)
	completed, err := runner.RunOnce(t.Context(), now.Add(time.Second), 2)
	require.NoError(t, err)
	require.Equal(t, 1, completed)
	require.NotNil(t, store.rows[0].Receipt)
	require.Nil(t, store.rows[1].Receipt)
	require.False(t, store.rows[1].Permanent)
	require.Contains(t, store.rows[1].LastError, "another log")
}
