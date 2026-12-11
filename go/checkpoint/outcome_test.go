// SPDX-License-Identifier: Apache-2.0

package checkpoint_test

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/action-state-group/checkpointed-local-log/go/checkpoint"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type outcomeVectors struct {
	Keys map[string]struct {
		LogID     string `json:"log_id"`
		PublicKey string `json:"public_key_hex"`
	} `json:"keys"`
	Statements map[string]string `json:"statements"`
	Cases      []struct {
		Name      string             `json:"name"`
		Statement string             `json:"statement"`
		Keys      *[]string          `json:"keys"`
		Expected  checkpoint.Outcome `json:"expected"`
	} `json:"cases"`
}

func readOutcomeVectors(t *testing.T) outcomeVectors {
	t.Helper()
	data, err := os.ReadFile("../../checkpoint-conformance-vectors/outcome-vectors.json")
	require.NoError(t, err)
	var vectors outcomeVectors
	require.NoError(t, json.Unmarshal(data, &vectors))
	require.NotEmpty(t, vectors.Cases)
	return vectors
}

// signers is nil for a null key list and non-nil, possibly empty, otherwise.
func (v outcomeVectors) signers(t *testing.T, names *[]string) []checkpoint.TrustedSigner {
	t.Helper()
	if names == nil {
		return nil
	}
	signers := []checkpoint.TrustedSigner{}
	for _, name := range *names {
		public, err := hex.DecodeString(v.Keys[name].PublicKey)
		require.NoError(t, err)
		key, err := checkpoint.RawTrustedKey(public)
		require.NoError(t, err)
		signer, err := checkpoint.NewTrustedSigner(v.Keys[name].LogID, key, checkpoint.ProfileDefault)
		require.NoError(t, err)
		signers = append(signers, signer)
	}
	return signers
}

// accepts is what the existing verifier says of the same statement and keys.
func accepts(statement []byte, signers []checkpoint.TrustedSigner) bool {
	record, err := checkpoint.ParseRecord(statement)
	if err != nil {
		return false
	}
	if signers == nil {
		return record.VerifySignature() == nil
	}
	for _, signer := range signers {
		if record.VerifySignatureWith(signer) == nil {
			return true
		}
	}
	return false
}

func TestStatementOutcomeVectors(t *testing.T) {
	vectors := readOutcomeVectors(t)
	for _, c := range vectors.Cases {
		t.Run(c.Name, func(t *testing.T) {
			statement, err := hex.DecodeString(vectors.Statements[c.Statement])
			require.NoError(t, err)
			signers := vectors.signers(t, c.Keys)
			assert.Equal(t, c.Expected, checkpoint.StatementOutcome(statement, signers))
			// The outcome only names the reason: it is "verified" exactly when
			// the existing verifier accepts. The one exception is -19, which
			// ParseRecord refuses and StatementOutcome reads.
			if c.Statement == "ed25519 valid" || c.Statement == "ed25519 bad signature" {
				_, err := checkpoint.ParseRecord(statement)
				assert.Error(t, err, "ParseRecord still refuses -19")
				return
			}
			assert.Equal(t, c.Expected == checkpoint.OutcomeVerified, accepts(statement, signers))
		})
	}
}

func TestStatementOutcomeOfNoStatement(t *testing.T) {
	assert.Equal(t, checkpoint.OutcomeMalformed, checkpoint.StatementOutcome(nil, nil))
	assert.Equal(t, checkpoint.OutcomeMalformed, checkpoint.StatementOutcome(nil, []checkpoint.TrustedSigner{}))
}
