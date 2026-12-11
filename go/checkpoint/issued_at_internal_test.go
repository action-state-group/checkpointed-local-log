// SPDX-License-Identifier: Apache-2.0

package checkpoint

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"strings"
	"testing"
	"time"

	"github.com/action-state-group/checkpointed-local-log/go/cll"
	"github.com/action-state-group/checkpointed-local-log/go/store/memory"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	cose "github.com/veraison/go-cose"
)

// resignIssuedAt rewrites a statement's issued_at and signs it again.
func resignIssuedAt(t *testing.T, statement []byte, signer cose.Signer, issuedAt string) []byte {
	t.Helper()
	var message cose.Sign1Message
	require.NoError(t, message.UnmarshalCBOR(statement))
	claims, err := decodeWireClaims(message.Payload)
	require.NoError(t, err)
	claims.IssuedAt = issuedAt
	message.Payload, err = canonicalCBOR.Marshal(claims)
	require.NoError(t, err)
	message.Signature = nil
	require.NoError(t, message.Sign(rand.Reader, nil, signer))
	encoded, err := message.MarshalCBOR()
	require.NoError(t, err)
	return encoded
}

func TestBothSignersVerifyAndHashIssuedAtAsSigned(t *testing.T) {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	edSigner, err := NewEd25519Signer(private)
	require.NoError(t, err)
	edCOSE, err := cose.NewSigner(cose.AlgorithmEdDSA, private)
	require.NoError(t, err)
	ml := newTestMLDSASigner(t, mldsa.MLDSA65(), ProfileDefault)

	for name, test := range map[string]struct {
		signer Signer
		cose   cose.Signer
	}{
		"ed25519": {edSigner, edCOSE},
		"ml-dsa":  {ml, mldsaCOSESigner{private: ml.private, alg: cose.Algorithm(ml.alg)}},
	} {
		t.Run(name, func(t *testing.T) {
			payload, peak := testPayload(t, test.signer.KeyID())
			original, err := test.signer.SignCheckpoint(t.Context(), payload, [][]byte{peak}, nil, nil)
			require.NoError(t, err)
			for _, text := range []string{
				"2026-12-06T13:00:00+01:00",
				"2026-12-06T12:00:00.0000000001Z",
				"2026-12-06T12:00:00.000Z",
			} {
				statement := resignIssuedAt(t, original, test.cose, text)
				record, err := ParseRecord(statement)
				require.NoError(t, err, text)
				asSigned := strings.Replace(string(payload), "2026-12-06T12:00:00Z", text, 1)
				require.NotEqual(t, string(payload), asSigned)

				entry, err := record.EntryHash()
				require.NoError(t, err)
				digest := sha256.Sum256([]byte(asSigned))
				want := sha256.Sum256(digest[:])
				assert.Equal(t, want[:], entry, text)

				// The signing body with the signed text is this
				// checkpoint's. So is this library's UTC form, unless it
				// drops part of the signed time.
				assert.NoError(t, test.signer.VerifyCheckpoint([]byte(asSigned), statement), text)
				utc, err := record.Payload().CanonicalJSON()
				require.NoError(t, err)
				if text == "2026-12-06T12:00:00.0000000001Z" {
					assert.Error(t, test.signer.VerifyCheckpoint(utc, statement), text)
				} else {
					assert.NoError(t, test.signer.VerifyCheckpoint(utc, statement), text)
				}
				other := strings.Replace(string(payload), "2026-12-06T12:00:00Z", "2026-12-06T14:00:00+02:00", 1)
				assert.Error(t, test.signer.VerifyCheckpoint([]byte(other), statement), "another text of an instant")
			}
		})
	}
}

// A caller that changes Timestamp hashes the changed time, not the signed text.
func TestEntryHashFollowsAChangedTimestamp(t *testing.T) {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	signer, err := NewEd25519Signer(private)
	require.NoError(t, err)
	payload, peak := testPayload(t, signer.KeyID())
	statement, err := signer.SignCheckpoint(t.Context(), payload, [][]byte{peak}, nil, nil)
	require.NoError(t, err)
	record, err := ParseRecord(statement)
	require.NoError(t, err)
	before, err := record.EntryHash()
	require.NoError(t, err)
	record.Timestamp = record.Timestamp.Add(time.Second)
	after, err := record.EntryHash()
	require.NoError(t, err)
	assert.NotEqual(t, before, after)
}

// The runner reads its stored checkpoint again before it advances.
func TestRunnerReadsAStoredCheckpointWithIssuedAtAsSigned(t *testing.T) {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	signer, err := NewEd25519Signer(private)
	require.NoError(t, err)
	edCOSE, err := cose.NewSigner(cose.AlgorithmEdDSA, private)
	require.NoError(t, err)
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	entry := cll.AppendInput{Value: bytes.Repeat([]byte{1}, cll.EntryBytes), AppendedAt: now}
	config := DefaultRunnerConfig("stored-log")
	config.Cadence.CadenceEntries = 1

	for _, text := range []string{
		"2026-12-06T13:00:00+01:00",
		"2026-12-06T12:00:00.0000000001Z",
		"2026-12-06T12:00:00.000Z",
	} {
		store := memory.New()
		_, err = store.Append(t.Context(), entry)
		require.NoError(t, err)
		runner, err := NewRunner(config, store, signer)
		require.NoError(t, err)
		_, err = runner.RunOnce(t.Context(), now)
		require.NoError(t, err)
		state, err := store.LoadCLL(t.Context())
		require.NoError(t, err)
		require.NotNil(t, state.Checkpoint)
		state.Checkpoint.Bytes = resignIssuedAt(t, state.Checkpoint.Bytes, edCOSE, text)

		rewritten := memory.New()
		_, err = rewritten.Append(t.Context(), entry)
		require.NoError(t, err)
		require.NoError(t, rewritten.CommitCLL(t.Context(), 0, nil, state))
		runner, err = NewRunner(config, rewritten, signer)
		require.NoError(t, err)
		_, err = runner.RunOnce(t.Context(), now.Add(time.Hour))
		assert.NoError(t, err, text)
		require.NoError(t, store.Close())
		require.NoError(t, rewritten.Close())
	}
}
