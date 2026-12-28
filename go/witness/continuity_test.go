package witness_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"math"
	"os"
	"slices"
	"testing"

	"github.com/action-state-group/checkpointed-local-log/go/checkpoint"
	"github.com/action-state-group/checkpointed-local-log/go/witness"
	"github.com/fxamacker/cbor/v2"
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
	Unprotected []struct {
		ID        string
		Statement string `json:"statement_hex"`
		Accepted  bool
	} `json:"unprotected_header"`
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
	require.Len(t, v.Counting, 48)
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

// The vectors' producer and ts-a keys, public fixtures of their generator.
var (
	producerKey = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x07}, 32))
	serviceKey  = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x11}, 32))
)

func marshal(t *testing.T, value any) []byte {
	t.Helper()
	mode, err := cbor.CoreDetEncOptions().EncMode()
	require.NoError(t, err)
	out, err := mode.Marshal(value)
	require.NoError(t, err)
	return out
}

func sign1(t *testing.T, key ed25519.PrivateKey, protected []byte, unprotected any, payload, signed []byte) []byte {
	t.Helper()
	signature := ed25519.Sign(key, marshal(t, []any{"Signature1", protected, []byte{}, signed}))
	var attached any
	if payload != nil {
		attached = payload
	}
	return marshal(t, cbor.Tag{Number: 18, Content: []any{protected, unprotected, attached, signature}})
}

// variant is cp1 with its claims changed, signed again.
func variant(t *testing.T, v continuityVectors, change func(map[any]any)) []byte {
	t.Helper()
	var tag cbor.Tag
	require.NoError(t, cbor.Unmarshal(unhex(t, v.Checkpoints["cp1"].COSE), &tag))
	parts := tag.Content.([]any)
	protected := parts[0].([]byte)
	var claims map[any]any
	require.NoError(t, cbor.Unmarshal(parts[2].([]byte), &claims))
	change(claims)
	payload := marshal(t, claims)
	return sign1(t, producerKey, protected, map[any]any{}, payload, payload)
}

func TestWire02Limits(t *testing.T) {
	v, producer, _ := continuityFixture(t)
	for name, change := range map[string]func(map[any]any){
		"unknown float claim":  func(c map[any]any) { c["x"] = 1.1 },
		"unknown 70 KiB claim": func(c map[any]any) { c["x"] = make([]byte, 70<<10) },
	} {
		_, err := checkpoint.VerifyWire02(variant(t, v, change), producer)
		assert.NoError(t, err, name)
	}
	_, err := checkpoint.VerifyWire02(variant(t, v, func(c map[any]any) {
		c["x"] = []any{map[any]any{false: 0}}
	}), producer)
	assert.ErrorContains(t, err, "map key")
	_, err = checkpoint.VerifyWire02(variant(t, v, func(c map[any]any) {
		c["log_size"], c["commitment"] = uint64(1<<50), make([]byte, 64)
		delete(c, "leaf_count")
	}), producer)
	assert.ErrorContains(t, err, "too large")
}

func TestCountReceiptsIatAboveInt64(t *testing.T) {
	v, producer, services := continuityFixture(t)
	statement := variant(t, v, func(map[any]any) {})
	cp, err := checkpoint.VerifyWire02(statement, producer)
	require.NoError(t, err)
	entry := sha256.Sum256(statement)
	root := sha256.Sum256(append([]byte{0}, entry[:]...))
	for _, c := range []struct {
		now     int64
		iat     uint64
		counted bool
	}{
		{math.MaxInt64, 1 << 63, true},
		{math.MaxInt64, 1<<63 + 1, false},
		{-1, math.MaxUint64, false}, // the distance is 2^64
	} {
		iat := c.iat
		protected := marshal(t, map[int64]any{
			1: -8, 395: 1, 15: map[int64]any{6: iat}, witness.ContinuityLabel: []any{1, cp.Digest[:]},
		})
		proofs := map[int64]any{396: map[int64]any{-1: []any{marshal(t, []any{1, 0, []any{}})}}}
		receipt := sign1(t, serviceKey, protected, proofs, nil, root[:])
		result, err := witness.CountReceipts(statement,
			[]witness.ContinuityReceipt{{ServiceID: "ts-a", Receipt: receipt}}, services,
			witness.ContinuityPolicy{Allowance: 1}, producer, c.now)
		require.NoError(t, err)
		assert.Equal(t, c.counted, result.Counted["ts-a"], "%d at %d: %v", iat, c.now, result.Refused)
	}
}

// The -04 form judges the unprotected header as the -01 form does
// (checkpointed-local-log#346); the statement verifies whatever it holds.
func TestWire02UnprotectedHeaderVectors(t *testing.T) {
	v, producer, _ := continuityFixture(t)
	require.NotEmpty(t, v.Unprotected)
	for _, c := range v.Unprotected {
		t.Run(c.ID, func(t *testing.T) {
			_, err := checkpoint.VerifyWire02(unhex(t, c.Statement), producer)
			if c.Accepted {
				assert.NoError(t, err)
			} else {
				assert.Error(t, err)
			}
		})
	}
}

func TestWire02RefusesAnIssuedAtThatIsNotADate(t *testing.T) {
	v, producer, _ := continuityFixture(t)
	for _, text := range []string{"yesterday", "", "2026-02-30T00:00:00Z"} {
		_, err := checkpoint.VerifyWire02(variant(t, v, func(c map[any]any) { c["issued_at"] = text }), producer)
		assert.ErrorContains(t, err, "issued_at", text)
	}
}

func TestClaimsOutOfOrderAreNotCounted(t *testing.T) {
	raw, err := os.ReadFile("../../checkpoint-conformance-vectors/encoding-vectors.json")
	require.NoError(t, err)
	var doc struct {
		Key   string `json:"public_key_hex"`
		Cases []struct {
			Name      string `json:"name"`
			Statement string `json:"statement_hex"`
		} `json:"cases"`
	}
	require.NoError(t, json.Unmarshal(raw, &doc))
	key := unhex(t, doc.Key)
	var statement []byte
	for _, c := range doc.Cases {
		switch c.Name {
		case "payload claims out of order":
			statement = unhex(t, c.Statement)
		case "claims out of order and a wrong issued_at":
			// A second fault keeps its own reason.
			_, other := checkpoint.VerifyWire02(unhex(t, c.Statement), key)
			require.ErrorContains(t, other, "issued_at")
			require.NotErrorIs(t, other, checkpoint.ErrClaimsOutOfOrder)
		}
	}
	require.NotEmpty(t, statement)
	_, err = checkpoint.VerifyWire02(statement, key)
	require.ErrorIs(t, err, checkpoint.ErrClaimsOutOfOrder)
	result, err := witness.CountReceipts(statement, []witness.ContinuityReceipt{{ServiceID: "ts-a", Receipt: []byte("r")}},
		[]witness.ContinuityService{{ID: "ts-a", PublicKey: key}}, witness.ContinuityPolicy{}, key, 0)
	require.NoError(t, err)
	assert.Empty(t, result.Counted)
	assert.Equal(t, []witness.ContinuityRefusal{{ServiceID: "ts-a", Reason: "not counted: claims out of order"}}, result.Refused)
}
