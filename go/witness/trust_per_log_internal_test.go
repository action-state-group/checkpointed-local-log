package witness

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/action-state-group/checkpointed-local-log/go/checkpoint"
	"github.com/stretchr/testify/require"
)

// A checkpoint of a log whose sub differs from its iss is delivered and its
// receipts verified with the key held for that log, and for no other.
func TestWitnessKeyIsHeldForOneLog(t *testing.T) {
	raw, err := os.ReadFile("../../checkpoint-conformance-vectors/log-key-vectors.json")
	require.NoError(t, err)
	var vectors struct {
		PublicKey string `json:"public_key_hex"`
		Cases     []struct {
			Name string `json:"name"`
			Iss  string `json:"iss"`
			Sub  string `json:"sub"`
			COSE string `json:"cose_hex"`
		} `json:"cases"`
	}
	require.NoError(t, json.Unmarshal(raw, &vectors))
	public, err := hex.DecodeString(vectors.PublicKey)
	require.NoError(t, err)
	key, err := checkpoint.RawTrustedKey(public)
	require.NoError(t, err)
	found := false
	for _, c := range vectors.Cases {
		if c.Name != "an unrelated sub" {
			continue
		}
		found = true
		statement, err := hex.DecodeString(c.COSE)
		require.NoError(t, err)
		record, err := checkpoint.ParseRecord(statement)
		require.NoError(t, err)
		own, err := checkpoint.NewTrustedSignerForLog(c.Iss, c.Sub, key, checkpoint.ProfileDefault)
		require.NoError(t, err)
		require.NoError(t, verifyCheckpointSignature(statement, record, []checkpoint.TrustedSigner{own}))
		issuerOnly, err := checkpoint.NewTrustedSigner(c.Iss, key, checkpoint.ProfileDefault)
		require.NoError(t, err)
		err = verifyCheckpointSignature(statement, record, []checkpoint.TrustedSigner{issuerOnly})
		require.ErrorIs(t, err, ErrSignerNotTrusted)
	}
	require.True(t, found)

	// Two logs of one log id are told apart by their issuers, in either order.
	signers := map[string]checkpoint.TrustedSigner{}
	records := map[string]checkpoint.Record{}
	statements := map[string][]byte{}
	pair := []string{"separator in iss, sub equal to iss", "the joined pair giving that text"}
	for _, c := range vectors.Cases {
		if c.Name != pair[0] && c.Name != pair[1] {
			continue
		}
		signers[c.Name], err = checkpoint.NewTrustedSignerForLog(c.Iss, c.Sub, key, checkpoint.ProfileDefault)
		require.NoError(t, err)
		statements[c.Name], err = hex.DecodeString(c.COSE)
		require.NoError(t, err)
		records[c.Name], err = checkpoint.ParseRecord(statements[c.Name])
		require.NoError(t, err)
	}
	require.Len(t, signers, 2)
	require.Equal(t, records[pair[0]].LogID, records[pair[1]].LogID)
	for _, order := range [][]checkpoint.TrustedSigner{
		{signers[pair[0]], signers[pair[1]]}, {signers[pair[1]], signers[pair[0]]},
	} {
		for _, name := range pair {
			require.NoError(t, verifyCheckpointSignature(statements[name], records[name], order), name)
		}
	}
}
