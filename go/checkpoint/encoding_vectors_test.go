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

// One well-signed checkpoint in other encodings: every reader refuses each
// form that breaks the rule and takes each control.
func TestEncodingVectors(t *testing.T) {
	raw, err := os.ReadFile("../../checkpoint-conformance-vectors/encoding-vectors.json")
	require.NoError(t, err)
	var vectors struct {
		PublicKey string `json:"public_key_hex"`
		Cases     []struct {
			Name      string             `json:"name"`
			Expected  checkpoint.Outcome `json:"expected"`
			Statement string             `json:"statement_hex"`
		} `json:"cases"`
	}
	require.NoError(t, json.Unmarshal(raw, &vectors))
	require.NotEmpty(t, vectors.Cases)
	key, err := hex.DecodeString(vectors.PublicKey)
	require.NoError(t, err)
	for _, c := range vectors.Cases {
		t.Run(c.Name, func(t *testing.T) {
			statement, err := hex.DecodeString(c.Statement)
			require.NoError(t, err)
			assert.Equal(t, c.Expected, checkpoint.StatementOutcome(statement, nil))
			_, err = checkpoint.VerifyWire02(statement, key)
			assert.Equal(t, c.Expected == checkpoint.OutcomeVerified, err == nil, "wire form: %v", err)
		})
	}
}
