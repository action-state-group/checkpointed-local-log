package witness_test

import (
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/action-state-group/checkpointed-local-log/go/checkpoint"
	"github.com/action-state-group/checkpointed-local-log/go/witness"
)

func TestCNSA2CountingVectors(t *testing.T) {
	v, _, services := continuityFixture(t)
	raw, err := os.ReadFile("../../receipt-continuity-vectors/vectors.json")
	require.NoError(t, err)
	var cases struct {
		CNSA2 []struct {
			ID, Profile string
			Checkpoint  string `json:"checkpoint_hex"`
			Producer    string `json:"producer_key"`
			Now         int64
			Receipts    []struct {
				Service string
				Receipt string `json:"receipt_hex"`
			}
			Counted []string
			Refused [][2]string
		} `json:"cnsa2_counting"`
	}
	require.NoError(t, json.Unmarshal(raw, &cases))
	require.Len(t, cases.CNSA2, 9)
	profiles := map[string]checkpoint.SignatureProfile{"default": checkpoint.ProfileDefault, "cnsa2": checkpoint.ProfileCNSA2}
	for _, c := range cases.CNSA2 {
		t.Run(c.ID, func(t *testing.T) {
			var receipts []witness.ContinuityReceipt
			for _, r := range c.Receipts {
				receipts = append(receipts, witness.ContinuityReceipt{ServiceID: r.Service, Receipt: unhex(t, r.Receipt)})
			}
			result, err := witness.CountReceiptsWithProfile(unhex(t, c.Checkpoint), receipts, services,
				v.policy(nil), unhex(t, c.Producer), c.Now, profiles[c.Profile])
			require.NoError(t, err)
			counted := []string{}
			for id := range result.Counted {
				counted = append(counted, id)
			}
			slices.Sort(counted)
			assert.Equal(t, c.Counted, counted, "%v", result.Refused)
			require.Len(t, result.Refused, len(c.Refused))
			for i, refused := range result.Refused {
				assert.Equal(t, c.Refused[i][0], refused.ServiceID)
				assert.True(t, strings.HasPrefix(refused.Reason, c.Refused[i][1]), refused.Reason)
			}
		})
	}
}

func TestAnUnknownProfileIsAnError(t *testing.T) {
	v, producer, services := continuityFixture(t)
	_, err := witness.CountReceiptsWithProfile(nil, nil, services, v.policy(nil), producer, 0, checkpoint.SignatureProfile(9))
	assert.ErrorContains(t, err, "unknown signature profile")
	_, err = checkpoint.VerifyWire02WithProfile(nil, producer, checkpoint.SignatureProfile(9))
	assert.ErrorContains(t, err, "unknown signature profile")
}
