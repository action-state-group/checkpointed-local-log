package witness

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/action-state-group/checkpointed-local-log/go/checkpoint"
	"github.com/action-state-group/checkpointed-local-log/go/cll"
	"github.com/action-state-group/checkpointed-local-log/go/store/memory"
	"github.com/stretchr/testify/require"
)

func newMLDSASigner(t *testing.T, params mldsa.Parameters, profile checkpoint.SignatureProfile) *checkpoint.MLDSASigner {
	t.Helper()
	key, err := mldsa.GenerateKey(params)
	require.NoError(t, err)
	signer, err := checkpoint.NewMLDSASigner(key, profile)
	require.NoError(t, err)
	return signer
}

func trusted(t *testing.T, signer *checkpoint.MLDSASigner, logID string) checkpoint.TrustedSigner {
	t.Helper()
	value, err := signer.TrustedSigner(logID)
	require.NoError(t, err)
	return value
}

func mldsaStatement(t *testing.T, signer *checkpoint.MLDSASigner) []byte {
	t.Helper()
	root := bytes.Repeat([]byte{0x02}, 32)
	payload, err := (checkpoint.Payload{
		LogID: "log", KeyID: signer.KeyID(), MMRSize: 1, Root: fmt.Sprintf("%x", root),
		Timestamp: time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC),
	}).CanonicalJSON()
	require.NoError(t, err)
	statement, err := signer.SignCheckpoint(t.Context(), payload, [][]byte{root}, nil, nil)
	require.NoError(t, err)
	return statement
}

// A real ML-DSA checkpoint goes through the plain client to a witness that
// returns a signed receipt, and the receipt verifier checks it against the
// trusted signer and the pinned authority key.
func TestPlainClientSubmitsMLDSACheckpointAndVerifiesItsReceipt(t *testing.T) {
	for _, test := range []struct {
		name    string
		params  mldsa.Parameters
		profile checkpoint.SignatureProfile
	}{
		{"ml-dsa-65", mldsa.MLDSA65(), checkpoint.ProfileDefault},
		{"ml-dsa-87", mldsa.MLDSA87(), checkpoint.ProfileDefault},
	} {
		t.Run(test.name, func(t *testing.T) {
			signer := newMLDSASigner(t, test.params, test.profile)
			statement := mldsaStatement(t, signer)
			authorityPublic, authorityPrivate, err := ed25519.GenerateKey(rand.Reader)
			require.NoError(t, err)
			var received [][]byte
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, err := io.ReadAll(r.Body)
				require.NoError(t, err)
				received = append(received, body)
				record, err := checkpoint.ParseRecord(body)
				require.NoError(t, err)
				entry, err := record.EntryHash()
				require.NoError(t, err)
				require.NoError(t, json.NewEncoder(w).Encode(map[string]any{
					"receipt_b64":       base64.StdEncoding.EncodeToString(signedReceipt(t, entry, authorityPrivate)),
					"entry_hash":        hex.EncodeToString(entry),
					"entry_hash_scheme": EntryHashSchemeCheckpointDigest,
					"leaf_index":        0, "tree_size": 1,
				}))
			}))
			t.Cleanup(server.Close)
			plain, err := NewClient(server.URL, server.Client(), 0)
			require.NoError(t, err)
			verifier, err := NewReceiptVerifier(authorityPublic)
			require.NoError(t, err)

			// Without a trusted signer the ML-DSA checkpoint is not sent.
			_, err = plain.Submit(t.Context(), statement)
			require.ErrorIs(t, err, ErrSignerNotTrusted)
			require.Empty(t, received)

			// A trusted signer for another key does not vouch for it either.
			other := newMLDSASigner(t, test.params, test.profile)
			_, err = plain.WithTrustedSigners(trusted(t, other, "log")).Submit(t.Context(), statement)
			require.ErrorIs(t, err, ErrSignerNotTrusted)
			require.Empty(t, received)

			signerTrust := trusted(t, signer, "log")
			receipt, err := plain.WithTrustedSigners(signerTrust).Submit(t.Context(), statement)
			require.NoError(t, err)
			require.Equal(t, [][]byte{statement}, received)
			require.ErrorIs(t, verifier.Verify(statement, receipt), ErrSignerNotTrusted)
			require.NoError(t, verifier.WithTrustedSigners(signerTrust).Verify(statement, receipt))

			tampered := append([]byte(nil), statement...)
			tampered[len(tampered)-1] ^= 1
			require.Error(t, verifier.WithTrustedSigners(signerTrust).Verify(tampered, receipt))

			// The key is trusted for log "log" only.
			_, err = plain.WithTrustedSigners(trusted(t, signer, "another-log")).Submit(t.Context(), statement)
			require.ErrorIs(t, err, ErrSignerNotTrusted)
			require.ErrorIs(t, verifier.WithTrustedSigners(trusted(t, signer, "another-log")).Verify(statement, receipt), ErrSignerNotTrusted)
		})
	}
}

func TestSCRAPIClientSubmitsMLDSACheckpoint(t *testing.T) {
	service := newSCRAPIService(t, "created")
	signer := newMLDSASigner(t, mldsa.MLDSA65(), checkpoint.ProfileDefault)
	statement := mldsaStatement(t, signer)
	client := service.client(t)

	_, err := client.Submit(t.Context(), statement)
	require.ErrorIs(t, err, ErrSignerNotTrusted)
	require.Empty(t, service.received)

	receipt, err := client.WithTrustedSigners(trusted(t, signer, "log")).Submit(t.Context(), statement)
	require.NoError(t, err)
	require.Equal(t, [][]byte{statement}, service.received)
	anchor := sha256.Sum256(statement)
	require.Equal(t, hex.EncodeToString(anchor[:]), receipt.EntryHash)
	require.True(t, scrapiReceiptVerifies(t, service, anchor[:], receipt))
}

// pendingMLDSAStore cuts one Ed25519 checkpoint, then rotates to an ML-DSA
// signer and cuts a second under the same LogID, leaving both queued for the
// witness.
func pendingRotatedStore(t *testing.T) (*memory.Store, time.Time, checkpoint.TrustedSigner, checkpoint.TrustedSigner) {
	t.Helper()
	store := memory.New()
	t.Cleanup(func() { require.NoError(t, store.Close()) })
	now := time.Now().UTC().Truncate(time.Millisecond)
	_, err := store.Append(t.Context(), cll.AppendInput{Value: bytes.Repeat([]byte{1}, cll.EntryBytes), AppendedAt: now})
	require.NoError(t, err)
	edPublic, edPrivate, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	ed, err := checkpoint.NewEd25519Signer(edPrivate)
	require.NoError(t, err)
	config := checkpoint.DefaultRunnerConfig("delivery-log")
	config.Cadence.CadenceEntries = 1
	config.WitnessIDs = []string{"anchor"}
	runner, err := checkpoint.NewRunner(config, store, ed)
	require.NoError(t, err)
	_, err = runner.RunOnce(t.Context(), now)
	require.NoError(t, err)

	ml := newMLDSASigner(t, mldsa.MLDSA65(), checkpoint.ProfileDefault)
	prior, err := checkpoint.NewTrustedSigner("delivery-log", checkpoint.TrustedKey{Kty: checkpoint.KeyTypeOKP, Crv: checkpoint.CurveEd25519, Pub: edPublic}, checkpoint.ProfileDefault)
	require.NoError(t, err)
	config.PriorSigners = []checkpoint.TrustedSigner{prior}
	rotated, err := checkpoint.NewRunner(config, store, ml)
	require.NoError(t, err)
	_, err = store.Append(t.Context(), cll.AppendInput{Value: bytes.Repeat([]byte{2}, cll.EntryBytes), AppendedAt: now.Add(time.Second)})
	require.NoError(t, err)
	_, err = rotated.RunOnce(t.Context(), now.Add(time.Second))
	require.NoError(t, err)
	state, err := store.LoadCLL(t.Context())
	require.NoError(t, err)
	require.Len(t, state.Witnesses, 2)
	return store, now.Add(time.Hour), trusted(t, ml, "delivery-log"), prior
}

func receiptRows(t *testing.T, store *memory.Store) []cll.WitnessState {
	t.Helper()
	state, err := store.LoadCLL(t.Context())
	require.NoError(t, err)
	return state.Witnesses
}

// Delivery verifies the queued ML-DSA checkpoint against the configured
// trusted signer; a key change with the old Ed25519 checkpoint still queued
// delivers both in order.
func TestDeliveryRunnerDeliversAcrossAKeyChange(t *testing.T) {
	store, now, mlTrusted, edTrusted := pendingRotatedStore(t)
	receipt := Receipt{Bytes: []byte("receipt"), EntryHashScheme: EntryHashSchemeCheckpointDigest, TreeSize: 1}
	config := DefaultDeliveryConfig()
	config.TrustedSigners = []checkpoint.TrustedSigner{mlTrusted, edTrusted}
	runner, err := NewDeliveryRunner(config, store,
		map[string]Submitter{"anchor": fakeSubmitter{receipt: receipt}},
		map[string]Verifier{"anchor": fakeVerifier{}},
	)
	require.NoError(t, err)
	completed, err := runner.RunOnce(t.Context(), now, 2)
	require.NoError(t, err)
	require.Equal(t, 2, completed)
	for _, row := range receiptRows(t, store) {
		require.NotNil(t, row.Receipt)
		require.False(t, row.Permanent)
	}
}

// A host that has not configured the ML-DSA key has a configuration problem,
// not a bad checkpoint: the row stays retryable.
func TestDeliveryRunnerKeepsAnUntrustedSignerRetryable(t *testing.T) {
	store, now, mlTrusted, edTrusted := pendingRotatedStore(t)
	receipt := Receipt{Bytes: []byte("receipt"), EntryHashScheme: EntryHashSchemeCheckpointDigest, TreeSize: 1}
	runner, err := NewDeliveryRunner(DefaultDeliveryConfig(), store,
		map[string]Submitter{"anchor": fakeSubmitter{receipt: receipt}},
		map[string]Verifier{"anchor": fakeVerifier{}},
	)
	require.NoError(t, err)
	completed, err := runner.RunOnce(t.Context(), now, 2)
	require.NoError(t, err)
	require.Equal(t, 1, completed, "the Ed25519 checkpoint delivers by its own key; the ML-DSA one is untrusted")
	stuck := undelivered(t, store)
	require.False(t, stuck.Permanent)
	require.Equal(t, uint32(1), stuck.Attempts)
	require.Contains(t, stuck.LastError, "not trusted")

	// Configuring the key lets the same row deliver; nothing was marked permanent.
	config := DefaultDeliveryConfig()
	config.TrustedSigners = []checkpoint.TrustedSigner{mlTrusted, edTrusted}
	runner, err = NewDeliveryRunner(config, store,
		map[string]Submitter{"anchor": fakeSubmitter{receipt: receipt}},
		map[string]Verifier{"anchor": fakeVerifier{}},
	)
	require.NoError(t, err)
	completed, err = runner.RunOnce(t.Context(), now.Add(24*time.Hour), 2)
	require.NoError(t, err)
	require.Equal(t, 1, completed)
}

func undelivered(t *testing.T, store *memory.Store) cll.WitnessState {
	t.Helper()
	for _, row := range receiptRows(t, store) {
		if row.Receipt == nil {
			return row
		}
	}
	t.Fatal("every row has a receipt")
	return cll.WitnessState{}
}

// The delivery config trusts the key but the client submitting it was built
// without it: the host's wiring is incomplete, so the row stays retryable
// rather than being sealed, and delivers once the client is fixed.
func TestDeliveryRunnerKeepsAClientWithoutTheSignerRetryable(t *testing.T) {
	store, now, mlTrusted, edTrusted := pendingRotatedStore(t)
	service := newSCRAPIService(t, "created")
	config := DefaultDeliveryConfig()
	config.TrustedSigners = []checkpoint.TrustedSigner{mlTrusted, edTrusted}
	build := func(client Submitter) *DeliveryRunner {
		runner, err := NewDeliveryRunner(config, store,
			map[string]Submitter{"anchor": client},
			map[string]Verifier{"anchor": fakeVerifier{}})
		require.NoError(t, err)
		return runner
	}
	// The Ed25519 row delivers (the client self-verifies it); the ML-DSA row
	// is refused by the client for want of the signer.
	_, err := build(service.client(t)).RunOnce(t.Context(), now, 2)
	require.NoError(t, err)
	stuck := undelivered(t, store)
	require.False(t, stuck.Permanent)
	require.Contains(t, stuck.LastError, "not trusted")

	_, err = build(service.client(t).WithTrustedSigners(mlTrusted, edTrusted)).RunOnce(t.Context(), now.Add(24*time.Hour), 2)
	require.NoError(t, err)
	for _, row := range receiptRows(t, store) {
		require.NotNil(t, row.Receipt)
	}
}

// A trusted key whose checkpoint does not verify is a bad checkpoint, not a
// configuration gap: it is sealed.
func TestDeliveryRunnerSealsATamperedMLDSACheckpoint(t *testing.T) {
	store := memory.New()
	t.Cleanup(func() { require.NoError(t, store.Close()) })
	now := time.Now().UTC().Truncate(time.Millisecond)
	_, err := store.Append(t.Context(), cll.AppendInput{Value: bytes.Repeat([]byte{1}, cll.EntryBytes), AppendedAt: now})
	require.NoError(t, err)
	ml := newMLDSASigner(t, mldsa.MLDSA65(), checkpoint.ProfileDefault)
	config := checkpoint.DefaultRunnerConfig("delivery-log")
	config.Cadence.CadenceEntries = 1
	config.WitnessIDs = []string{"anchor"}
	runner, err := checkpoint.NewRunner(config, store, ml)
	require.NoError(t, err)
	_, err = runner.RunOnce(t.Context(), now)
	require.NoError(t, err)
	state, err := store.LoadCLL(t.Context())
	require.NoError(t, err)
	// Carry the state to a fresh store with the queued copy's signature flipped.
	tampered := memory.New()
	t.Cleanup(func() { require.NoError(t, tampered.Close()) })
	for _, entry := range []cll.AppendInput{{Value: bytes.Repeat([]byte{1}, cll.EntryBytes), AppendedAt: now}} {
		_, err := tampered.Append(t.Context(), entry)
		require.NoError(t, err)
	}
	state.Witnesses[0].Checkpoint[len(state.Witnesses[0].Checkpoint)-1] ^= 1
	require.NoError(t, tampered.CommitCLL(t.Context(), 0, nil, state))

	deliveryConfig := DefaultDeliveryConfig()
	deliveryConfig.TrustedSigners = []checkpoint.TrustedSigner{trusted(t, ml, "delivery-log")}
	delivery, err := NewDeliveryRunner(deliveryConfig, tampered,
		map[string]Submitter{"anchor": fakeSubmitter{}}, map[string]Verifier{"anchor": fakeVerifier{}})
	require.NoError(t, err)
	_, err = delivery.RunOnce(t.Context(), now.Add(time.Hour), 1)
	require.NoError(t, err)
	sealed, err := tampered.GetWitness(t.Context(), "anchor", state.Witnesses[0].CheckpointSize)
	require.NoError(t, err)
	require.True(t, sealed.Permanent)
}

// With trusted signers configured, a signer outside the list does not vouch
// for a checkpoint, an Ed25519 one included.
func TestTrustedSignersExcludeUnlistedEd25519Keys(t *testing.T) {
	statement := checkpointStatement(t)
	record, err := checkpoint.ParseRecord(statement)
	require.NoError(t, err)
	require.NoError(t, verifyCheckpointSignature(statement, record, nil), "unconfigured: the Ed25519 record verifies against its own key")
	other := newMLDSASigner(t, mldsa.MLDSA87(), checkpoint.ProfileCNSA2)
	require.ErrorIs(t, verifyCheckpointSignature(statement, record, []checkpoint.TrustedSigner{trusted(t, other, "log")}), ErrSignerNotTrusted)

	// Listing the Ed25519 key for its log is how a rotation keeps old history readable.
	public, err := hex.DecodeString(record.KeyID)
	require.NoError(t, err)
	listed, err := checkpoint.NewTrustedSigner("log", checkpoint.TrustedKey{Kty: checkpoint.KeyTypeOKP, Crv: checkpoint.CurveEd25519, Pub: public}, checkpoint.ProfileDefault)
	require.NoError(t, err)
	require.NoError(t, verifyCheckpointSignature(statement, record, []checkpoint.TrustedSigner{trusted(t, other, "log"), listed}))
	wrongLog, err := checkpoint.NewTrustedSigner("another-log", checkpoint.TrustedKey{Kty: checkpoint.KeyTypeOKP, Crv: checkpoint.CurveEd25519, Pub: public}, checkpoint.ProfileDefault)
	require.NoError(t, err)
	require.ErrorIs(t, verifyCheckpointSignature(statement, record, []checkpoint.TrustedSigner{wrongLog}), ErrSignerNotTrusted)
}

func TestNewDeliveryRunnerRejectsAnInvalidTrustedSigner(t *testing.T) {
	config := DefaultDeliveryConfig()
	config.TrustedSigners = []checkpoint.TrustedSigner{{}}
	_, err := NewDeliveryRunner(config, memory.New(),
		map[string]Submitter{"anchor": fakeSubmitter{}}, map[string]Verifier{"anchor": fakeVerifier{}})
	require.ErrorIs(t, err, cll.ErrInvalid)
}

// The receipt verifier lacking the signer is as much a configuration gap as the
// client lacking it: the row stays retryable.
func TestDeliveryRunnerKeepsAReceiptVerifierWithoutTheSignerRetryable(t *testing.T) {
	store := memory.New()
	t.Cleanup(func() { require.NoError(t, store.Close()) })
	now := time.Now().UTC().Truncate(time.Millisecond)
	_, err := store.Append(t.Context(), cll.AppendInput{Value: bytes.Repeat([]byte{1}, cll.EntryBytes), AppendedAt: now})
	require.NoError(t, err)
	ml := newMLDSASigner(t, mldsa.MLDSA65(), checkpoint.ProfileDefault)
	config := checkpoint.DefaultRunnerConfig("delivery-log")
	config.Cadence.CadenceEntries = 1
	config.WitnessIDs = []string{"anchor"}
	runner, err := checkpoint.NewRunner(config, store, ml)
	require.NoError(t, err)
	_, err = runner.RunOnce(t.Context(), now)
	require.NoError(t, err)

	authority, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	verifier, err := NewReceiptVerifier(authority)
	require.NoError(t, err)
	deliveryConfig := DefaultDeliveryConfig()
	deliveryConfig.TrustedSigners = []checkpoint.TrustedSigner{trusted(t, ml, "delivery-log")}
	delivery, err := NewDeliveryRunner(deliveryConfig, store,
		map[string]Submitter{"anchor": fakeSubmitter{receipt: Receipt{Bytes: []byte("receipt"), EntryHashScheme: EntryHashSchemeCheckpointDigest, TreeSize: 1}}},
		map[string]Verifier{"anchor": verifier})
	require.NoError(t, err)
	_, err = delivery.RunOnce(t.Context(), now.Add(time.Hour), 1)
	require.NoError(t, err)
	row := undelivered(t, store)
	require.False(t, row.Permanent)
	require.Equal(t, uint32(1), row.Attempts)
	require.Contains(t, row.LastError, "not trusted")
}
