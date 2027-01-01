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
			Sub      string `json:"sub"`
			COSE     string `json:"cose_hex"`
			Expected struct {
				Issuer string `json:"issuer"`
				LogID  string `json:"log_id"`
			} `json:"expected"`
		} `json:"cases"`
		DifferentLogs [][2]string `json:"different_logs"`
		Trust         []struct {
			Case    string  `json:"case"`
			Iss     string  `json:"iss"`
			Sub     *string `json:"sub"`
			Outcome string  `json:"outcome"`
		} `json:"trust"`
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
		// The trusted key is held for the checkpoint's own log.
		sub := c.Sub
		if c.Expected.LogID == c.Iss {
			sub = c.Iss
		}
		signer, err := NewTrustedSignerForLog(c.Iss, sub, key, ProfileDefault)
		require.NoError(t, err, c.Name)
		require.NoError(t, record.VerifySignatureWith(signer), c.Name)
		logs[c.Name] = [2]string{record.Issuer, record.LogID}
	}
	require.NotEmpty(t, vectors.Trust)
	for _, trust := range vectors.Trust {
		sub := trust.Iss
		if trust.Sub != nil {
			sub = *trust.Sub
		}
		signer, err := NewTrustedSignerForLog(trust.Iss, sub, key, ProfileDefault)
		require.NoError(t, err, trust)
		for _, c := range vectors.Cases {
			if c.Name != trust.Case {
				continue
			}
			statement, err := hex.DecodeString(c.COSE)
			require.NoError(t, err)
			record, err := ParseRecord(statement)
			require.NoError(t, err)
			err = record.VerifySignatureWith(signer)
			require.Equal(t, trust.Outcome == "verified", err == nil, trust)
			require.Equal(t, trust.Outcome, string(StatementOutcome(statement, []TrustedSigner{signer})), trust)
		}
	}
	for _, pair := range vectors.DifferentLogs {
		require.NotEqual(t, logs[pair[0]], logs[pair[1]], pair)
	}
}
