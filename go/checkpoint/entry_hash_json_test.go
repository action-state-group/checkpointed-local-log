// SPDX-License-Identifier: Apache-2.0

package checkpoint

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/stretchr/testify/require"
)

// A payload a caller built either way still matches a record whose log name the
// two JSON texts write differently, and no other payload does.
func TestMatchPayloadTakesBothJSONTexts(t *testing.T) {
	data, err := os.ReadFile("../../checkpoint-conformance-vectors/outcome-vectors.json")
	require.NoError(t, err)
	var vectors struct {
		Statements map[string]string `json:"statements"`
	}
	require.NoError(t, json.Unmarshal(data, &vectors))
	for _, name := range []string{"with a non-ASCII letter", "with an ampersand"} {
		statement, err := hex.DecodeString(vectors.Statements["ed25519 log name "+name])
		require.NoError(t, err)
		record, err := ParseRecord(statement)
		require.NoError(t, err)
		fields, err := record.signedFields()
		require.NoError(t, err)
		plain, err := json.Marshal(fields)
		require.NoError(t, err)
		ascii, err := entryHashJSON(fields)
		require.NoError(t, err)
		require.NotEqual(t, plain, ascii, name)
		require.NoError(t, record.matchPayload(plain), name)
		require.NoError(t, record.matchPayload(ascii), name)
		require.Error(t, record.matchPayload(bytes.Replace(ascii, []byte(`"mmr_size":1`), []byte(`"mmr_size":3`), 1)), name)
	}
}
