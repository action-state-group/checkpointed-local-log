// SPDX-License-Identifier: Apache-2.0

package witness

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The witness client's receipt profile stays EdDSA (-8): what counting also
// accepts (-19, ML-DSA) it still refuses.
func TestDecodeReceiptRefusesCountingOnlyAlgorithms(t *testing.T) {
	raw, err := os.ReadFile("testdata/mldsa_continuity.json")
	require.NoError(t, err)
	var doc struct {
		Receipts []struct {
			Why     string `json:"why"`
			Receipt string `json:"receipt_hex"`
		} `json:"receipts"`
	}
	require.NoError(t, json.Unmarshal(raw, &doc))
	seen := map[string]bool{}
	for _, r := range doc.Receipts {
		receipt, err := hex.DecodeString(r.Receipt)
		require.NoError(t, err)
		switch r.Why {
		case "Ed25519 service under -8":
			_, err = decodeReceipt(receipt)
			assert.NoError(t, err)
		case "Ed25519 service under -19", "ML-DSA-65 service", "ML-DSA-87 service":
			_, err = decodeReceipt(receipt)
			assert.ErrorContains(t, err, "alg", r.Why)
		default:
			continue
		}
		seen[r.Why] = true
	}
	assert.Len(t, seen, 4)
}
