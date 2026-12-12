package witness

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/action-state-group/checkpointed-local-log/go/checkpoint"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// With no trusted signers configured, an Ed25519 checkpoint verifies under the
// key it carries whether it names the algorithm -19 or -8.
func TestVerifyCheckpointSignatureWithNoSignersAcceptsBothEd25519Labels(t *testing.T) {
	data, err := os.ReadFile("../../checkpoint-conformance-vectors/outcome-vectors.json")
	require.NoError(t, err)
	var vectors struct {
		Statements map[string]string `json:"statements"`
	}
	require.NoError(t, json.Unmarshal(data, &vectors))
	for _, name := range []string{"ed25519 valid", "eddsa valid"} {
		statement, err := hex.DecodeString(vectors.Statements[name])
		require.NoError(t, err)
		record, err := checkpoint.ParseRecord(statement)
		require.NoError(t, err, name)
		assert.NoError(t, verifyCheckpointSignature(statement, record, nil), name)
	}
}
