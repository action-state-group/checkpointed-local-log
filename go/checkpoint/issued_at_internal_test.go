// SPDX-License-Identifier: Apache-2.0

package checkpoint

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"strings"
	"testing"
	"time"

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

				// The signing body with the signed text, or in this
				// library's UTC form, is this checkpoint's.
				assert.NoError(t, test.signer.VerifyCheckpoint([]byte(asSigned), statement), text)
				utc, err := record.Payload().CanonicalJSON()
				require.NoError(t, err)
				assert.NoError(t, test.signer.VerifyCheckpoint(utc, statement), text)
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
