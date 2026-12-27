// SPDX-License-Identifier: Apache-2.0

package checkpoint

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/action-state-group/checkpointed-local-log/go/mmr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/veraison/go-cose"
)

// emptyLogStatements are the shared outcome vectors' statements for the empty
// log (size 0) in each wire form, and the faults a reader must refuse.
func emptyLogStatements(t *testing.T) map[string][]byte {
	t.Helper()
	data, err := os.ReadFile("../../checkpoint-conformance-vectors/outcome-vectors.json")
	require.NoError(t, err)
	var vectors struct {
		Statements map[string]string `json:"statements"`
	}
	require.NoError(t, json.Unmarshal(data, &vectors))
	out := map[string][]byte{}
	for name, encoded := range vectors.Statements {
		if strings.HasPrefix(name, "ed25519 empty log ") || strings.HasPrefix(name, "ed25519 log of one leaf") {
			statement, err := hex.DecodeString(encoded)
			require.NoError(t, err)
			out[name] = statement
		}
	}
	require.NotEmpty(t, out)
	return out
}

// The empty log reads in the -04 form (zero-length commitment) and the -01
// form (h'80'), verifies, hashes, and is the first checkpoint of its log.
func TestParseRecordReadsTheEmptyLog(t *testing.T) {
	statements := emptyLogStatements(t)
	for _, name := range []string{
		"ed25519 empty log with a zero-length commitment",
		"ed25519 empty log with an empty peak array commitment",
	} {
		t.Run(name, func(t *testing.T) {
			record, err := ParseRecord(statements[name])
			require.NoError(t, err)
			assert.Zero(t, record.MMRSize)
			assert.Zero(t, record.PrevSize)
			assert.Equal(t, hex.EncodeToString(make([]byte, 32)), record.Root)
			assert.Empty(t, record.PrevRoot)
			assert.Empty(t, record.NewPeaks)
			assert.Empty(t, record.PrevPeaks)
			assert.Nil(t, record.ConsistencyProof)
			if record.EarlierForm() {
				require.NoError(t, record.VerifyEarlierFormSignature())
			} else {
				require.NoError(t, record.VerifySignature())
			}
			_, err = record.EntryHash()
			require.NoError(t, err)
		})
	}
}

// Faults around the empty log stay refused.
func TestParseRecordRefusesMalformedEmptyLogs(t *testing.T) {
	statements := emptyLogStatements(t)
	for _, name := range []string{
		"ed25519 empty log with a null commitment",
		"ed25519 empty log with a peak in its commitment",
		"ed25519 empty log with an empty array previous commitment",
		"ed25519 empty log after a previous checkpoint",
		"ed25519 log of one leaf with a zero-length commitment",
	} {
		t.Run(name, func(t *testing.T) {
			require.Contains(t, statements, name)
			_, err := ParseRecord(statements[name])
			assert.Error(t, err)
		})
	}
}

// Go reads the empty log but never writes one: a size-0 payload is refused
// by both signers' public SignCheckpoint, for either log hash.
func TestSignersRefuseTheEmptyLog(t *testing.T) {
	_, private, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	edSigner, err := NewEd25519Signer(private)
	require.NoError(t, err)
	cnsa := newTestMLDSASigner(t, mldsa.MLDSA87(), ProfileCNSA2)
	for _, signer := range []Signer{edSigner, cnsa} {
		h := SignerHash(signer)
		body, err := json.Marshal(map[string]any{
			"key_id": signer.KeyID(), "kind": "mmr_checkpoint", "log_id": "empty", "mmr_size": 0,
			"prev_root": "", "prev_size": 0, "root": hex.EncodeToString(make([]byte, h.Size())),
			"timestamp": "2026-12-16T00:00:00Z", "v": 1,
		})
		require.NoError(t, err)
		_, err = signer.SignCheckpoint(t.Context(), body, nil, nil, nil)
		assert.Error(t, err, h.String())
	}
}

// An MMR_SHA384 log's empty-log statement (a CNSA 2.0 ML-DSA-87 signature)
// reads with a 48-byte zero root and verifies under the trusted key; one that
// carries a consistency proof, which the empty log cannot have, is refused.
func TestEmptyLogOfAnMMRSHA384Log(t *testing.T) {
	signer := newTestMLDSASigner(t, mldsa.MLDSA87(), ProfileCNSA2)
	statement := func(proof []byte) []byte {
		claims, err := canonicalCBOR.Marshal(emitClaims{
			Kind: wireKind, Commitment: []byte{}, PrevCommitment: []byte{}, IssuedAt: "2026-12-16T00:00:00Z",
			ConsistencyProof: proof,
		})
		require.NoError(t, err)
		message := cose.NewSign1Message()
		message.Headers.Protected.SetAlgorithm(cose.Algorithm(signer.alg))
		message.Headers.Protected[cose.HeaderLabelContentType] = ContentType
		message.Headers.Protected[cose.HeaderLabelKeyID] = append([]byte(nil), signer.kid...)
		_, err = message.Headers.Protected.SetCWTClaims(cose.CWTClaims{cose.CWTClaimIssuer: "empty", cose.CWTClaimSubject: "empty"})
		require.NoError(t, err)
		message.Payload = claims
		require.NoError(t, message.Sign(rand.Reader, nil, mldsaCOSESigner{private: signer.private, alg: cose.Algorithm(signer.alg)}))
		encoded, err := message.MarshalCBOR()
		require.NoError(t, err)
		return encoded
	}
	record, err := ParseRecordWith(mmr.SHA384, statement(nil))
	require.NoError(t, err)
	assert.Zero(t, record.MMRSize)
	assert.Equal(t, hex.EncodeToString(make([]byte, 48)), record.Root)
	assert.Empty(t, record.NewPeaks)
	require.NoError(t, record.VerifySignatureWith(trustedFor(t, signer, "empty")))
	_, err = ParseRecordWith(mmr.SHA384, statement([]byte{0x40}))
	assert.Error(t, err)
}

// A signer's VerifyCheckpoint takes the signing body with issued_at as signed
// or in this library's UTC form; the empty log matches both.
func TestEmptyLogPayloadMatchesBothTimestampForms(t *testing.T) {
	record, err := ParseRecord(emptyLogStatements(t)["ed25519 empty log with a zero-length commitment"])
	require.NoError(t, err)
	canonical, err := record.utcJSON()
	require.NoError(t, err)
	require.NoError(t, record.matchPayload(canonical))
	record.issuedAt = record.Timestamp.Format("2006-01-02T15:04:05.000Z07:00")
	require.NotEqual(t, record.Timestamp.UTC().Format(time.RFC3339Nano), record.issuedAt)
	signedText, err := record.signedJSON()
	require.NoError(t, err)
	assert.NotEqual(t, canonical, signedText)
	require.NoError(t, record.matchPayload(canonical))
	require.NoError(t, record.matchPayload(signedText))
}

// Draft -06: iss and sub are non-empty, and both are the payload's log ID.
func TestSignersRefuseAnEmptyLogID(t *testing.T) {
	_, private, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	signer, err := NewEd25519Signer(private)
	require.NoError(t, err)
	sign := func(logID string) error {
		body, err := json.Marshal(map[string]any{
			"key_id": signer.KeyID(), "kind": "mmr_checkpoint", "log_id": logID, "mmr_size": 1,
			"prev_root": "", "prev_size": 0, "root": hex.EncodeToString(bytes.Repeat([]byte{0xaa}, 32)),
			"timestamp": "2026-12-16T00:00:00Z", "v": 1,
		})
		require.NoError(t, err)
		_, err = signer.SignCheckpoint(t.Context(), body, [][]byte{bytes.Repeat([]byte{0xaa}, 32)}, nil, nil)
		return err
	}
	require.NoError(t, sign("log"))
	assert.Error(t, sign(""))
}
