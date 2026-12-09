// SPDX-License-Identifier: Apache-2.0

package witness_test

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/action-state-group/checkpointed-local-log/go/checkpoint"
	"github.com/action-state-group/checkpointed-local-log/go/witness"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func mldsaDoc(t *testing.T) mldsaDocument {
	t.Helper()
	raw, err := os.ReadFile(mldsaFixtures)
	require.NoError(t, err)
	var doc mldsaDocument
	require.NoError(t, json.Unmarshal(raw, &doc))
	require.Len(t, doc.Checkpoints, 2)
	require.Len(t, doc.Refused, 12)
	require.Len(t, doc.Receipts, 24)
	return doc
}

func TestVerifyWire02MLDSA(t *testing.T) {
	doc := mldsaDoc(t)
	for name, c := range doc.Checkpoints {
		producer := unhex(t, doc.Producers[name])
		cp, err := checkpoint.VerifyWire02(unhex(t, c.COSE), producer)
		require.NoError(t, err, name)
		assert.Equal(t, c.Digest, hex.EncodeToString(cp.Digest[:]), name)

		tampered := unhex(t, c.COSE)
		tampered[len(tampered)-1] ^= 1
		_, err = checkpoint.VerifyWire02(tampered, producer)
		assert.ErrorContains(t, err, "signature", name)
		for other, key := range doc.Producers {
			if other != name {
				_, err = checkpoint.VerifyWire02(unhex(t, c.COSE), unhex(t, key))
				assert.Error(t, err, name)
			}
		}
		_, err = checkpoint.VerifyWire02(unhex(t, c.COSE), producer[:len(producer)-1])
		assert.Error(t, err, name)
	}
	for _, c := range doc.Refused {
		_, err := checkpoint.VerifyWire02(unhex(t, c.COSE), unhex(t, doc.Producers[c.Producer]))
		assert.Error(t, err, "%s: %s", c.Producer, c.Why)
	}
}

func TestVerifyWire02Encodings(t *testing.T) {
	doc := mldsaDoc(t)
	require.Len(t, doc.Encodings, 19)
	for _, c := range doc.Encodings {
		_, err := checkpoint.VerifyWire02(unhex(t, c.COSE), unhex(t, doc.EncodingProducer))
		if c.Accepted {
			assert.NoError(t, err, c.Why)
		} else {
			assert.Error(t, err, c.Why)
		}
	}
}

func TestCountReceiptsMLDSA(t *testing.T) {
	doc := mldsaDoc(t)
	var services []witness.ContinuityService
	for id, key := range doc.Services {
		services = append(services, witness.ContinuityService{ID: id, PublicKey: unhex(t, key)})
	}
	policy := witness.ContinuityPolicy{Allowance: doc.Policy.Allowance, MaxCadence: doc.Policy.MaxCadence, DefaultCadence: doc.Policy.DefaultCadence}
	count := func(c mldsaReceipt, receipt []byte) witness.ContinuityResult {
		result, err := witness.CountReceipts(unhex(t, doc.Checkpoints[c.Producer].COSE),
			[]witness.ContinuityReceipt{{ServiceID: c.Service, Receipt: receipt}},
			services, policy, unhex(t, doc.Producers[c.Producer]), doc.Now)
		require.NoError(t, err)
		return result
	}
	for _, c := range doc.Receipts {
		receipt := unhex(t, c.Receipt)
		assert.Equal(t, c.Counted, count(c, receipt).Counted[c.Service], "%s: %s", c.Producer, c.Why)
		if c.Counted {
			receipt[len(receipt)-1] ^= 1
			assert.False(t, count(c, receipt).Counted[c.Service], "tampered %s: %s", c.Producer, c.Why)
		}
	}
}
