package witness_test

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"os"
	"slices"
	"testing"

	"github.com/action-state-group/checkpointed-local-log/go/checkpoint"
	"github.com/action-state-group/checkpointed-local-log/go/witness"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type continuityPolicy struct {
	Allowance      uint64 `json:"allowance"`
	MaxCadence     uint64 `json:"max_cadence"`
	DefaultCadence uint64 `json:"default_cadence"`
}

type continuityVectors struct {
	Conventions map[string]string `json:"conventions"`
	Services    map[string]struct {
		PublicKey  string `json:"public_key"`
		Configured bool   `json:"configured"`
	} `json:"services"`
	Policy      continuityPolicy `json:"policy"`
	Checkpoints map[string]struct {
		COSE   string `json:"cose_hex"`
		Digest string `json:"digest"`
	} `json:"checkpoints"`
	Counting []struct {
		ID, Checkpoint, Service string
		Receipt                 string `json:"receipt_hex"`
		Now                     int64
		Counted                 bool
		Policy                  *continuityPolicy
	} `json:"counting"`
	Sets []struct {
		ID, Checkpoint string
		Now            int64
		Receipts       []struct {
			Service string
			Receipt string `json:"receipt_hex"`
		}
		CountedServices []string `json:"counted_services"`
		Policy          *continuityPolicy
	} `json:"sets"`
}

func continuityFixture(t *testing.T) (continuityVectors, ed25519.PublicKey, []witness.ContinuityService) {
	t.Helper()
	raw, err := os.ReadFile("../../receipt-continuity-vectors/vectors.json")
	require.NoError(t, err)
	var v continuityVectors
	require.NoError(t, json.Unmarshal(raw, &v))
	var services []witness.ContinuityService
	for id, s := range v.Services {
		if s.Configured {
			services = append(services, witness.ContinuityService{ID: id, PublicKey: unhex(t, s.PublicKey)})
		}
	}
	return v, unhex(t, v.Conventions["producer_key"]), services
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	require.NoError(t, err)
	return b
}

func (v continuityVectors) policy(p *continuityPolicy) witness.ContinuityPolicy {
	if p == nil {
		p = &v.Policy
	}
	return witness.ContinuityPolicy{Allowance: p.Allowance, MaxCadence: p.MaxCadence, DefaultCadence: p.DefaultCadence}
}

func TestCountingVectors(t *testing.T) {
	v, producer, services := continuityFixture(t)
	require.Len(t, v.Counting, 42)
	for _, c := range v.Counting {
		t.Run(c.ID, func(t *testing.T) {
			result, err := witness.CountReceipts(unhex(t, v.Checkpoints[c.Checkpoint].COSE),
				[]witness.ContinuityReceipt{{ServiceID: c.Service, Receipt: unhex(t, c.Receipt)}},
				services, v.policy(c.Policy), producer, c.Now)
			require.NoError(t, err)
			assert.Equal(t, c.Counted, result.Counted[c.Service], "%v", result.Refused)
			assert.Equal(t, !c.Counted, len(result.Refused) > 0)
		})
	}
}

func TestCountingSets(t *testing.T) {
	v, producer, services := continuityFixture(t)
	require.NotEmpty(t, v.Sets)
	for _, c := range v.Sets {
		t.Run(c.ID, func(t *testing.T) {
			var receipts []witness.ContinuityReceipt
			for _, r := range c.Receipts {
				receipts = append(receipts, witness.ContinuityReceipt{ServiceID: r.Service, Receipt: unhex(t, r.Receipt)})
			}
			result, err := witness.CountReceipts(unhex(t, v.Checkpoints[c.Checkpoint].COSE), receipts, services, v.policy(c.Policy), producer, c.Now)
			require.NoError(t, err)
			var counted []string
			for id := range result.Counted {
				counted = append(counted, id)
			}
			slices.Sort(counted)
			slices.Sort(c.CountedServices)
			assert.Equal(t, c.CountedServices, counted)
		})
	}
}

func TestWire02Vectors(t *testing.T) {
	v, producer, _ := continuityFixture(t)
	for _, name := range []string{"cp1", "cp2", "cp4"} {
		cp, err := checkpoint.VerifyWire02(unhex(t, v.Checkpoints[name].COSE), producer)
		require.NoError(t, err, name)
		assert.Equal(t, v.Checkpoints[name].Digest, hex.EncodeToString(cp.Digest[:]), name)
	}
	for _, c := range v.Counting {
		if c.ID == "neg-checkpoint-fails-its-checks" {
			_, err := checkpoint.VerifyWire02(unhex(t, v.Checkpoints[c.Checkpoint].COSE), producer)
			assert.ErrorContains(t, err, "consistency_proof")
		}
	}
	_, err := checkpoint.VerifyWire02(unhex(t, v.Checkpoints["cp1"].COSE), make(ed25519.PublicKey, 32))
	assert.Error(t, err)
}

func TestCountReceiptsRefusesNonEd25519ServiceKey(t *testing.T) {
	_, err := witness.CountReceipts(nil, nil, []witness.ContinuityService{{ID: "x", PublicKey: make([]byte, 1)}}, witness.ContinuityPolicy{}, nil, 0)
	assert.Error(t, err)
}

func TestWire02CLL02Vectors(t *testing.T) {
	raw, err := os.ReadFile("../../cll-02-vectors/vectors.json")
	require.NoError(t, err)
	var v struct {
		KID                   string
		Checkpoints, Negative []struct {
			ID   string
			COSE string `json:"cose_hex"`
		}
	}
	require.NoError(t, json.Unmarshal(raw, &v))
	producer := ed25519.PublicKey(unhex(t, v.KID))
	require.Len(t, v.Checkpoints, 4)
	for _, c := range v.Checkpoints {
		_, err := checkpoint.VerifyWire02(unhex(t, c.COSE), producer)
		assert.NoError(t, err, c.ID)
	}
	refused := 0
	for _, c := range v.Negative {
		// These two are the service's continuity state, not one checkpoint.
		if c.ID == "fail-registration-not-continuous" || c.ID == "sub-per-checkpoint-is-first-seen" {
			continue
		}
		_, err := checkpoint.VerifyWire02(unhex(t, c.COSE), producer)
		assert.Error(t, err, c.ID)
		refused++
	}
	assert.Equal(t, 13, refused)
}
