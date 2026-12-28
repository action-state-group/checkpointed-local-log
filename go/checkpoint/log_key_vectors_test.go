package checkpoint

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/stretchr/testify/require"
)

// The log id and issuer of a checkpoint, by its CWT iss and sub.
func TestLogKeyVectors(t *testing.T) {
	raw, err := os.ReadFile("../../checkpoint-conformance-vectors/log-key-vectors.json")
	require.NoError(t, err)
	var vectors struct {
		PublicKey string `json:"public_key_hex"`
		Cases     []struct {
			Name     string `json:"name"`
			Iss      string `json:"iss"`
			COSE     string `json:"cose_hex"`
			Expected struct {
				Issuer string `json:"issuer"`
				LogID  string `json:"log_id"`
			} `json:"expected"`
		} `json:"cases"`
		DifferentLogs [][2]string `json:"different_logs"`
	}
	require.NoError(t, json.Unmarshal(raw, &vectors))
	require.NotEmpty(t, vectors.Cases)
	public, err := hex.DecodeString(vectors.PublicKey)
	require.NoError(t, err)
	key, err := RawTrustedKey(public)
	require.NoError(t, err)
	logs := map[string][2]string{}
	for _, c := range vectors.Cases {
		statement, err := hex.DecodeString(c.COSE)
		require.NoError(t, err)
		record, err := ParseRecord(statement)
		require.NoError(t, err, c.Name)
		require.Equal(t, c.Expected.Issuer, record.Issuer, c.Name)
		require.Equal(t, c.Expected.LogID, record.LogID, c.Name)
		// The trusted key is the issuer's, whichever log of it this names.
		signer, err := NewTrustedSigner(c.Iss, key, ProfileDefault)
		require.NoError(t, err, c.Name)
		require.NoError(t, record.VerifySignatureWith(signer), c.Name)
		logs[c.Name] = [2]string{record.Issuer, record.LogID}
	}
	for _, pair := range vectors.DifferentLogs {
		require.NotEqual(t, logs[pair[0]], logs[pair[1]], pair)
	}
}
