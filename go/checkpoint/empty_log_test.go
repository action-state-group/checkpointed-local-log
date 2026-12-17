// SPDX-License-Identifier: Apache-2.0

package checkpoint

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/action-state-group/checkpointed-local-log/go/mmr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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
			require.NoError(t, record.VerifySignature())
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

// Go reads the empty log but never writes one: a payload of size 0 does not
// sign.
func TestPayloadOfSizeZeroDoesNotSign(t *testing.T) {
	for _, h := range []mmr.Hash{mmr.SHA256, mmr.SHA384} {
		payload := Payload{
			LogID: "empty", KeyID: hex.EncodeToString(make([]byte, h.Size())),
			Root: hex.EncodeToString(make([]byte, h.Size())), Timestamp: time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC),
		}.WithHash(h)
		_, err := payload.CanonicalJSON()
		assert.Error(t, err, h.String())
		err = validatePeakCommitments(payload, nil, nil)
		assert.Error(t, err, h.String())
	}
}

// An MMR_SHA384 log's empty root is 48 zero bytes, and its -04 claims at size
// 0 read as no peaks.
func TestEmptyLogOfAnMMRSHA384Log(t *testing.T) {
	assert.Equal(t, make([]byte, 48), rootFromPeaks(mmr.SHA384, nil))
	claims, err := canonicalCBOR.Marshal(emitClaims{
		Kind: wireKind, Commitment: []byte{}, PrevCommitment: []byte{}, IssuedAt: "2026-12-16T00:00:00Z",
	})
	require.NoError(t, err)
	wire, newPeaks, prevPeaks, proof, err := readClaims(mmr.SHA384, claims, true)
	require.NoError(t, err)
	assert.Zero(t, wire.LogSize)
	assert.Empty(t, newPeaks)
	assert.Empty(t, prevPeaks)
	assert.Nil(t, proof)
}
