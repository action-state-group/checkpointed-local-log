package checkpoint_test

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/action-state-group/checkpointed-local-log/go/checkpoint"
)

// Every checkpoint of cll-03-signature-vectors, on the wire-form path, under
// the profile its case names.
func TestWire02SignatureVectors(t *testing.T) {
	raw, err := os.ReadFile("../../cll-03-signature-vectors/vectors.json")
	require.NoError(t, err)
	var v struct {
		Cases []struct {
			ID, Profile, Expect string
			COSE                string `json:"cose_hex"`
			Key                 struct{ Pub, X string }
		}
	}
	require.NoError(t, json.Unmarshal(raw, &v))
	seen := 0
	for _, c := range v.Cases {
		profile := checkpoint.ProfileDefault
		if c.Profile == "cnsa2" {
			profile = checkpoint.ProfileCNSA2
			seen++
		}
		statement, err := hex.DecodeString(c.COSE)
		require.NoError(t, err)
		key, err := hex.DecodeString(c.Key.Pub + c.Key.X)
		require.NoError(t, err)
		_, err = checkpoint.VerifyWire02WithProfile(statement, key, profile)
		assert.Equal(t, c.Expect == "valid", err == nil, "%s: %v", c.ID, err)
	}
	assert.Positive(t, seen)
}
