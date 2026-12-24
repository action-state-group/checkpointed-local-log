package checkpoint

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/action-state-group/checkpointed-local-log/go/mmr"
	"github.com/fxamacker/cbor/v2"
	"github.com/stretchr/testify/require"
)

// The -02 wire form (cll-02-vectors/): the claims this package emits equal the
// vectors' claims_hex byte for byte, with leaf_count, an OPTIONAL claim this
// package does not write, added where a vector carries it.
type cll02Wire struct {
	Entries     []string `json:"entries"`
	Conventions struct {
		LogIdentity struct {
			Sub string `json:"sub"`
		} `json:"log_identity"`
	} `json:"conventions"`
	Checkpoints []struct {
		ID     string `json:"id"`
		Claims struct {
			LogSize   uint64  `json:"log_size"`
			PrevSize  uint64  `json:"prev_size"`
			IssuedAt  string  `json:"issued_at"`
			Cadence   uint64  `json:"cadence"`
			LeafCount *uint64 `json:"leaf_count"`
		} `json:"claims"`
		ClaimsHex string `json:"claims_hex"`
	} `json:"checkpoints"`
}

func TestCLL02WireClaimsMatch(t *testing.T) {
	contents, err := os.ReadFile("../mmr/testdata/cll02_vectors.json")
	require.NoError(t, err)
	var v cll02Wire
	require.NoError(t, json.Unmarshal(contents, &v))
	// The cll-02 vectors' logs use the -02 leaf.
	tree, err := mmr.NewWithLeafFormat(nil, mmr.LeafFormatCLL02)
	require.NoError(t, err)
	for _, entry := range v.Entries {
		_, err := tree.AppendHexIdentity(entry)
		require.NoError(t, err)
	}
	for _, cp := range v.Checkpoints {
		c := cp.Claims
		peaks, err := tree.PeakHashesAt(c.LogSize)
		require.NoError(t, err)
		prevPeaks, err := tree.PeakHashesAt(c.PrevSize)
		require.NoError(t, err)
		issued, err := time.Parse(time.RFC3339, c.IssuedAt)
		require.NoError(t, err)
		payload := Payload{
			LogID: v.Conventions.LogIdentity.Sub, MMRSize: c.LogSize,
			Root: hex.EncodeToString(mmr.RootFromPeaks(peaks)), PrevSize: c.PrevSize,
			Timestamp: issued,
		}
		if c.PrevSize > 0 {
			payload.PrevRoot = hex.EncodeToString(mmr.RootFromPeaks(prevPeaks))
		}
		var proof *mmr.ConsistencyProof
		if c.PrevSize > 0 && c.PrevSize < c.LogSize {
			p, err := tree.ConsistencyProof(c.PrevSize, c.LogSize)
			require.NoError(t, err)
			proof = &p
		}
		cadence := c.Cadence
		got, err := encodeWireClaims(payload, peaks, prevPeaks, proof, &cadence)
		require.NoError(t, err, cp.ID)
		if c.LeafCount != nil {
			got = withLeafCount(t, got, *c.LeafCount)
		}
		require.Equal(t, cp.ClaimsHex, hex.EncodeToString(got), cp.ID)
	}
}

// withLeafCount adds the leaf_count claim to a claims map and re-encodes it
// deterministically.
func withLeafCount(t *testing.T, claims []byte, count uint64) []byte {
	t.Helper()
	var m map[string]cbor.RawMessage
	require.NoError(t, cbor.Unmarshal(claims, &m))
	value, err := canonicalCBOR.Marshal(count)
	require.NoError(t, err)
	m["leaf_count"] = value
	out, err := canonicalCBOR.Marshal(m)
	require.NoError(t, err)
	return out
}
