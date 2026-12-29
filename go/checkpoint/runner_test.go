package checkpoint_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/hex"
	"testing"
	"time"

	"github.com/action-state-group/checkpointed-local-log/go/checkpoint"
	"github.com/action-state-group/checkpointed-local-log/go/cll"
	"github.com/action-state-group/checkpointed-local-log/go/store/memory"
	"github.com/stretchr/testify/require"
)

func TestRunnerIndexesAndCheckpointsGenericEntries(t *testing.T) {
	store, signer := runnerFixture(t)
	started := time.Date(2026, 9, 2, 12, 0, 0, 0, time.UTC)
	appendEntries(t, store, started, 2)
	config := checkpoint.DefaultRunnerConfig("generic-log")
	config.Cadence.CadenceEntries = 2
	config.WitnessIDs = []string{"anchor"}
	runner, err := checkpoint.NewRunner(config, store, signer)
	require.NoError(t, err)

	changed, err := runner.RunOnce(t.Context(), started.Add(time.Minute))
	require.NoError(t, err)
	require.True(t, changed)
	state, err := store.LoadCLL(t.Context())
	require.NoError(t, err)
	require.Equal(t, uint64(2), state.IndexedSeq)
	require.NotNil(t, state.Checkpoint)
	record, err := checkpoint.ParseRecord(state.Checkpoint.Bytes)
	require.NoError(t, err)
	require.Equal(t, "generic-log", record.LogID)
	pending, err := store.PendingWitnesses(t.Context(), started.Add(time.Minute), 1)
	require.NoError(t, err)
	require.Len(t, pending, 1)
}

func TestRunnerPersistsAgeCadenceWithoutNewEntry(t *testing.T) {
	store, signer := runnerFixture(t)
	started := time.Date(2026, 9, 2, 12, 0, 0, 0, time.UTC)
	appendEntries(t, store, started, 1)
	config := checkpoint.DefaultRunnerConfig("generic-log")
	runner, err := checkpoint.NewRunner(config, store, signer)
	require.NoError(t, err)
	changed, err := runner.RunOnce(t.Context(), started)
	require.NoError(t, err)
	require.True(t, changed)
	state, err := store.LoadCLL(t.Context())
	require.NoError(t, err)
	require.Nil(t, state.Checkpoint)
	require.NotNil(t, state.FirstPendingAt)

	changed, err = runner.RunOnce(t.Context(), started.Add(15*time.Minute))
	require.NoError(t, err)
	require.True(t, changed)
	state, err = store.LoadCLL(t.Context())
	require.NoError(t, err)
	require.NotNil(t, state.Checkpoint)
	require.Nil(t, state.FirstPendingAt)
}

func TestRunnerLinksLatestCheckpoint(t *testing.T) {
	store, signer := runnerFixture(t)
	started := time.Date(2026, 9, 2, 12, 0, 0, 0, time.UTC)
	config := checkpoint.DefaultRunnerConfig("generic-log")
	config.Cadence.CadenceEntries = 1
	runner, err := checkpoint.NewRunner(config, store, signer)
	require.NoError(t, err)
	appendEntries(t, store, started, 1)
	_, err = runner.RunOnce(t.Context(), started)
	require.NoError(t, err)
	first, err := store.LoadCLL(t.Context())
	require.NoError(t, err)
	firstRecord, err := checkpoint.ParseRecord(first.Checkpoint.Bytes)
	require.NoError(t, err)
	appendEntriesFrom(t, store, started.Add(time.Minute), 2, 1)
	_, err = runner.RunOnce(t.Context(), started.Add(time.Minute))
	require.NoError(t, err)
	second, err := store.LoadCLL(t.Context())
	require.NoError(t, err)
	secondRecord, err := checkpoint.ParseRecord(second.Checkpoint.Bytes)
	require.NoError(t, err)
	require.Equal(t, first.Checkpoint.Size, secondRecord.PrevSize)
	require.Equal(t, firstRecord.Root, secondRecord.PrevRoot)
}

func TestRunnerRejectsTamperedCheckpoint(t *testing.T) {
	store, signer := runnerFixture(t)
	started := time.Date(2026, 9, 2, 12, 0, 0, 0, time.UTC)
	appendEntries(t, store, started, 1)
	config := checkpoint.DefaultRunnerConfig("generic-log")
	config.Cadence.CadenceEntries = 1
	runner, err := checkpoint.NewRunner(config, store, signer)
	require.NoError(t, err)
	_, err = runner.RunOnce(t.Context(), started)
	require.NoError(t, err)
	tampered := tamperedStore{CheckpointStore: store}
	runner, err = checkpoint.NewRunner(config, tampered, signer)
	require.NoError(t, err)
	_, err = runner.RunOnce(t.Context(), started.Add(time.Minute))
	require.ErrorIs(t, err, cll.ErrCorrupt)
}

type tamperedStore struct{ cll.CheckpointStore }

func (s tamperedStore) LoadCLL(ctx context.Context) (cll.State, error) {
	state, err := s.CheckpointStore.LoadCLL(ctx)
	if err == nil && state.Checkpoint != nil {
		state.Checkpoint.Bytes[len(state.Checkpoint.Bytes)-1] ^= 1
	}
	return state, err
}

func runnerFixture(t *testing.T) (*memory.Store, *checkpoint.Ed25519Signer) {
	t.Helper()
	store := memory.New()
	t.Cleanup(func() { require.NoError(t, store.Close()) })
	_, private, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	signer, err := checkpoint.NewEd25519Signer(private)
	require.NoError(t, err)
	return store, signer
}

func appendEntries(t *testing.T, store cll.Backend, started time.Time, count int) {
	appendEntriesFrom(t, store, started, 1, count)
}

func appendEntriesFrom(t *testing.T, store cll.Backend, started time.Time, start, count int) {
	t.Helper()
	for number := start; number < start+count; number++ {
		_, err := store.Append(t.Context(), cll.AppendInput{Value: bytes.Repeat([]byte{byte(number)}, cll.EntryBytes), AppendedAt: started.Add(time.Duration(number-start) * time.Second)})
		require.NoError(t, err)
	}
}

func mldsaSigner(t *testing.T, params mldsa.Parameters, profile checkpoint.SignatureProfile) *checkpoint.MLDSASigner {
	t.Helper()
	key, err := mldsa.GenerateKey(params)
	require.NoError(t, err)
	signer, err := checkpoint.NewMLDSASigner(key, profile)
	require.NoError(t, err)
	return signer
}

func TestRunnerCutsSignsPersistsAndRereadsMLDSACheckpoints(t *testing.T) {
	for _, test := range []struct {
		name    string
		params  mldsa.Parameters
		profile checkpoint.SignatureProfile
		alg     int64
		kidHex  int
	}{
		{"ml-dsa-65", mldsa.MLDSA65(), checkpoint.ProfileDefault, checkpoint.AlgMLDSA65, 64},
		{"ml-dsa-87", mldsa.MLDSA87(), checkpoint.ProfileDefault, checkpoint.AlgMLDSA87, 64},
	} {
		t.Run(test.name, func(t *testing.T) {
			store := memory.New()
			t.Cleanup(func() { require.NoError(t, store.Close()) })
			signer := mldsaSigner(t, test.params, test.profile)
			started := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
			config := checkpoint.DefaultRunnerConfig("mldsa-log")
			config.Cadence.CadenceEntries = 1
			runner, err := checkpoint.NewRunner(config, store, signer)
			require.NoError(t, err)

			appendEntries(t, store, started, 1)
			changed, err := runner.RunOnce(t.Context(), started)
			require.NoError(t, err)
			require.True(t, changed)
			first, err := store.LoadCLL(t.Context())
			require.NoError(t, err)
			firstRecord, err := checkpoint.ParseRecord(first.Checkpoint.Bytes)
			require.NoError(t, err)
			require.Equal(t, test.alg, firstRecord.Alg)
			require.Len(t, firstRecord.KeyID, test.kidHex)
			require.Equal(t, signer.KeyID(), firstRecord.KeyID)

			// A new runner over the same store re-reads the persisted checkpoint and links the next one.
			runner, err = checkpoint.NewRunner(config, store, signer)
			require.NoError(t, err)
			appendEntriesFrom(t, store, started.Add(time.Minute), 2, 2)
			_, err = runner.RunOnce(t.Context(), started.Add(time.Minute))
			require.NoError(t, err)
			second, err := store.LoadCLL(t.Context())
			require.NoError(t, err)
			secondRecord, err := checkpoint.ParseRecord(second.Checkpoint.Bytes)
			require.NoError(t, err)
			require.Equal(t, firstRecord.Root, secondRecord.PrevRoot)
			require.NotNil(t, secondRecord.ConsistencyProof)
			trusted, err := signer.TrustedSigner("mldsa-log")
			require.NoError(t, err)
			require.NoError(t, secondRecord.VerifySignatureWith(trusted))
		})
	}
}

// A CNSA 2.0 signer writes MMR_SHA384 logs: a runner whose signer's hash is
// not the store's refuses before it signs or writes anything, and names the
// hash it found.
func TestRunnerRefusesASignerOfAnotherLogHash(t *testing.T) {
	started := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	cnsa := mldsaSigner(t, mldsa.MLDSA87(), checkpoint.ProfileCNSA2)
	_, defaultSigner := runnerFixture(t)
	for _, test := range []struct {
		name   string
		hash   cll.Hash
		signer checkpoint.Signer
		found  string
	}{
		{"cnsa signer on a sha256 log", cll.HashSHA256, cnsa, `"sha256"`},
		{"default signer on a sha384 log", cll.HashSHA384, defaultSigner, `"sha384"`},
	} {
		t.Run(test.name, func(t *testing.T) {
			store, err := memory.NewWithHash(test.hash)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, store.Close()) })
			config := checkpoint.DefaultRunnerConfig("cnsa-log")
			config.Cadence.CadenceEntries = 1
			runner, err := checkpoint.NewRunner(config, store, test.signer)
			require.NoError(t, err)
			value := bytes.Repeat([]byte{1}, test.hash.Width())
			_, err = store.Append(t.Context(), cll.AppendInput{Value: value, AppendedAt: started})
			require.NoError(t, err)
			_, err = runner.RunOnce(t.Context(), started)
			require.ErrorIs(t, err, cll.ErrUnsupported)
			require.ErrorContains(t, err, test.found)
			state, err := store.LoadCLL(t.Context())
			require.NoError(t, err)
			require.Nil(t, state.Checkpoint, "no checkpoint is stored")
			require.Empty(t, state.Nodes, "nothing is written")
		})
	}
}

// A log's signing key and algorithm may change: the identity (LogID) and the
// MMR continue, and the old checkpoint is verified against a key the caller
// trusts for that log.
func TestRunnerContinuesTheLogAcrossAKeyChange(t *testing.T) {
	store, ed := runnerFixture(t)
	started := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	config := checkpoint.DefaultRunnerConfig("rotating-log")
	config.Cadence.CadenceEntries = 1
	runner, err := checkpoint.NewRunner(config, store, ed)
	require.NoError(t, err)
	appendEntries(t, store, started, 1)
	_, err = runner.RunOnce(t.Context(), started)
	require.NoError(t, err)
	before, err := store.LoadCLL(t.Context())
	require.NoError(t, err)
	oldRecord, err := checkpoint.ParseRecord(before.Checkpoint.Bytes)
	require.NoError(t, err)
	require.Equal(t, int64(-19), oldRecord.Alg)

	ml := mldsaSigner(t, mldsa.MLDSA65(), checkpoint.ProfileDefault)
	edPublic, err := hex.DecodeString(ed.KeyID())
	require.NoError(t, err)
	prior, err := checkpoint.NewTrustedSigner("rotating-log", checkpoint.TrustedKey{Kty: checkpoint.KeyTypeOKP, Crv: checkpoint.CurveEd25519, Pub: edPublic}, checkpoint.ProfileDefault)
	require.NoError(t, err)

	t.Run("an unknown key is refused and nothing is appended", func(t *testing.T) {
		for name, priors := range map[string][]checkpoint.TrustedSigner{"no prior signer": nil, "a different prior signer": {mustTrustedOKP(t, "rotating-log", ed25519PublicKey(t))}} {
			unconfigured := config
			unconfigured.PriorSigners = priors
			rotated, err := checkpoint.NewRunner(unconfigured, store, ml)
			require.NoError(t, err)
			appendEntriesFrom(t, store, started.Add(time.Minute), 2, 1)
			_, err = rotated.RunOnce(t.Context(), started.Add(time.Minute))
			require.ErrorIs(t, err, cll.ErrCorrupt, name)
			after, err := store.LoadCLL(t.Context())
			require.NoError(t, err)
			require.Equal(t, before.Checkpoint.Bytes, after.Checkpoint.Bytes, name)
			require.Equal(t, before.Size, after.Size, name)
			require.Equal(t, before.IndexedSeq, after.IndexedSeq, name)
		}
	})

	t.Run("a checkpoint signed by an unknown key for the same log and root is refused", func(t *testing.T) {
		stranger := mldsaSigner(t, mldsa.MLDSA65(), checkpoint.ProfileDefault)
		payload, err := oldRecord.Payload().CanonicalJSON()
		require.NoError(t, err)
		forgedPayload, err := checkpoint.Payload{
			LogID: oldRecord.LogID, KeyID: stranger.KeyID(), MMRSize: oldRecord.MMRSize, Root: oldRecord.Root, Timestamp: oldRecord.Timestamp,
		}.CanonicalJSON()
		require.NoError(t, err)
		require.NotEqual(t, payload, forgedPayload)
		forged, err := stranger.SignCheckpoint(t.Context(), forgedPayload, oldRecord.NewPeaks, nil, nil)
		require.NoError(t, err)
		forgedState := before
		forgedState.Checkpoint = &cll.CheckpointState{Bytes: forged, Size: before.Checkpoint.Size, IndexedSeq: before.Checkpoint.IndexedSeq, Peaks: before.Checkpoint.Peaks}
		withPrior := config
		withPrior.PriorSigners = []checkpoint.TrustedSigner{prior}
		rotated, err := checkpoint.NewRunner(withPrior, replacedStore{CheckpointStore: store, state: forgedState}, ml)
		require.NoError(t, err)
		appendEntriesFrom(t, store, started.Add(time.Minute), 2, 1)
		_, err = rotated.RunOnce(t.Context(), started.Add(time.Minute))
		require.ErrorIs(t, err, cll.ErrCorrupt)
		after, err := store.LoadCLL(t.Context())
		require.NoError(t, err)
		require.Equal(t, before.Checkpoint.Bytes, after.Checkpoint.Bytes)
	})

	t.Run("the trusted historical key lets the log continue under the same LogID", func(t *testing.T) {
		withPrior := config
		withPrior.PriorSigners = []checkpoint.TrustedSigner{prior}
		rotated, err := checkpoint.NewRunner(withPrior, store, ml)
		require.NoError(t, err)
		appendEntriesFrom(t, store, started.Add(time.Minute), 2, 1)
		changed, err := rotated.RunOnce(t.Context(), started.Add(time.Minute))
		require.NoError(t, err)
		require.True(t, changed)
		after, err := store.LoadCLL(t.Context())
		require.NoError(t, err)
		next, err := checkpoint.ParseRecord(after.Checkpoint.Bytes)
		require.NoError(t, err)
		require.Equal(t, oldRecord.LogID, next.LogID)
		require.Equal(t, int64(-49), next.Alg)
		require.Equal(t, ml.KeyID(), next.KeyID)
		require.Equal(t, oldRecord.Root, next.PrevRoot)
		require.NotNil(t, next.ConsistencyProof)
		mlTrusted, err := ml.TrustedSigner("rotating-log")
		require.NoError(t, err)
		require.NoError(t, next.VerifySignatureWith(mlTrusted))

		// The next run verifies the ML-DSA head by the current signer.
		appendEntriesFrom(t, store, started.Add(2*time.Minute), 3, 1)
		_, err = rotated.RunOnce(t.Context(), started.Add(2*time.Minute))
		require.NoError(t, err)
	})
}

func TestRunnerRejectsInvalidPriorSigners(t *testing.T) {
	store, signer := runnerFixture(t)
	config := checkpoint.DefaultRunnerConfig("rotating-log")
	config.PriorSigners = []checkpoint.TrustedSigner{{}}
	_, err := checkpoint.NewRunner(config, store, signer)
	require.ErrorIs(t, err, cll.ErrInvalid)

	// A key trusted for another log is not this log's prior signer.
	config.PriorSigners = []checkpoint.TrustedSigner{mustTrustedOKP(t, "another-log", ed25519PublicKey(t))}
	_, err = checkpoint.NewRunner(config, store, signer)
	require.ErrorIs(t, err, cll.ErrInvalid)
}

type replacedStore struct {
	cll.CheckpointStore
	state cll.State
}

func (s replacedStore) LoadCLL(ctx context.Context) (cll.State, error) { return s.state, nil }

func ed25519PublicKey(t *testing.T) ed25519.PublicKey {
	t.Helper()
	public, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	return public
}

func mustTrustedOKP(t *testing.T, logID string, public ed25519.PublicKey) checkpoint.TrustedSigner {
	t.Helper()
	trusted, err := checkpoint.NewTrustedSigner(logID, checkpoint.TrustedKey{Kty: checkpoint.KeyTypeOKP, Crv: checkpoint.CurveEd25519, Pub: public}, checkpoint.ProfileDefault)
	require.NoError(t, err)
	return trusted
}
