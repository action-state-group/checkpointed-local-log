// SPDX-License-Identifier: Apache-2.0

package witness_test

// testdata/mldsa_continuity.json holds ML-DSA checkpoints and Receipts that
// all four libraries verify, so no library only checks its own signatures.
// Regenerate with CLL_UPDATE_FIXTURES=1 go test ./witness -run TestGenerateMLDSAFixtures.

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/action-state-group/checkpointed-local-log/go/witness"
	"github.com/fxamacker/cbor/v2"
	"github.com/stretchr/testify/require"
)

const mldsaFixtures = "testdata/mldsa_continuity.json"

// mldsaCopies are the files the other libraries' tests read.
var mldsaCopies = []string{
	"../../python/tests/checkpoint/data/mldsa_continuity.json",
	"../../rust/checkpointed-local-log/tests/data/mldsa_continuity.json",
	"../../ts/test/testdata/mldsa_continuity.json",
}

func TestMLDSAFixtureCopiesAreCurrent(t *testing.T) {
	want, err := os.ReadFile(mldsaFixtures)
	require.NoError(t, err)
	for _, path := range mldsaCopies {
		got, err := os.ReadFile(path)
		require.NoError(t, err)
		require.Equal(t, string(want), string(got), path)
	}
}

type mldsaCheckpoint struct {
	Why      string `json:"why"`
	Producer string `json:"producer"`
	COSE     string `json:"cose_hex"`
	Digest   string `json:"digest"`
}

type mldsaReceipt struct {
	Why      string `json:"why"`
	Producer string `json:"producer"`
	Service  string `json:"service"`
	Receipt  string `json:"receipt_hex"`
	Counted  bool   `json:"counted"`
}

type mldsaDocument struct {
	Note        string                     `json:"note"`
	Now         int64                      `json:"now"`
	Policy      continuityPolicy           `json:"policy"`
	Producers   map[string]string          `json:"producers"`
	Services    map[string]string          `json:"services"`
	Checkpoints map[string]mldsaCheckpoint `json:"checkpoints"`
	Refused     []mldsaCheckpoint          `json:"refused_checkpoints"`
	Receipts    []mldsaReceipt             `json:"receipts"`
	// Encodings are validly signed by EncodingProducer; only the encoding or
	// size differs.
	EncodingProducer string          `json:"encoding_producer"`
	Encodings        []mldsaEncoding `json:"encodings"`
}

type mldsaEncoding struct {
	Why      string `json:"why"`
	COSE     string `json:"cose_hex"`
	Accepted bool   `json:"accepted"`
}

// mldsaEncodings builds checkpoints that differ only in encoding or size.
func mldsaEncodings(t *testing.T, payload []byte) (string, []mldsaEncoding) {
	t.Helper()
	key := ed25519.NewKeyFromSeed(append(make([]byte, 31), 0x54))
	public := []byte(key.Public().(ed25519.PublicKey))
	header := map[int]any{1: -19, 4: public, 15: map[int]any{1: "https://producer.example", 2: "https://producer.example/logs/1"}}
	var out []mldsaEncoding
	// add signs protected and body, then rewrite changes the outer bytes,
	// which the signature does not cover.
	// addUnprotected is add with the encoded unprotected header given.
	addUnprotected := func(why string, accepted bool, protected, unprotected, body []byte, rewrite func([]byte) []byte) {
		message := canonical(t, []any{"Signature1", protected, []byte{}, body})
		cose := append([]byte{0xd2, 0x84}, canonical(t, protected)...)
		cose = append(cose, unprotected...)
		cose = append(cose, canonical(t, body)...)
		cose = append(cose, canonical(t, ed25519.Sign(key, message))...)
		if rewrite != nil {
			cose = rewrite(cose)
		}
		out = append(out, mldsaEncoding{Why: why, COSE: hex.EncodeToString(cose), Accepted: accepted})
	}
	add := func(why string, accepted bool, protected, body []byte, rewrite func([]byte) []byte) {
		addUnprotected(why, accepted, protected, []byte{0xa0}, body, rewrite)
	}
	protected := canonical(t, header)
	require.Less(t, int(payload[0]&31), 23, "the payload map has a short head")
	require.Equal(t, byte(5), payload[0]>>5)
	// claim is the payload with one more claim, "x", encoded as value. "x" goes
	// first: its encoded key is shorter than any other claim's, so this is the
	// order RFC 8949 Section 4.2.1 gives.
	claim := func(value []byte) []byte {
		body := append([]byte{payload[0] + 1, 0x61, 'x'}, value...)
		return append(body, payload[1:]...)
	}
	// array is a claim holding n zeros.
	array := func(n int) []byte { return canonical(t, make([]int, n)) }
	// items counts the payload's array elements and map entries.
	var decoded any
	require.NoError(t, cbor.Unmarshal(payload, &decoded))
	var items func(any) int
	items = func(v any) int {
		n := 0
		switch v := v.(type) {
		case []any:
			for _, child := range v {
				n += 1 + items(child)
			}
		case map[any]any:
			for _, child := range v {
				n += 1 + items(child)
			}
		}
		return n
	}
	room := 10000 - items(decoded) - 1 // the "x" entry itself
	// nest is a claim of n arrays, the innermost holding a zero.
	nest := func(n int) []byte {
		value := []byte{0}
		for range n {
			value = append([]byte{0x81}, value...)
		}
		return value
	}

	add("unchanged", true, protected, payload, nil)
	add("an unknown float claim", false, protected, claim([]byte{0xfb, 0x3f, 0xf8, 0, 0, 0, 0, 0, 0}), nil)
	add("the same float claim in its shortest form", true, protected, claim([]byte{0xf9, 0x3e, 0x00}), nil)
	add("the element limit", true, protected, claim(array(room)), nil)
	add("over the element limit", false, protected, claim(array(room+1)), nil)
	add("over the element limit across two arrays", false, protected, claim(append(append([]byte{0x82}, array(6000)...), array(6000)...)), nil)
	add("the depth limit", true, protected, claim(nest(15)), nil)
	add("over the depth limit", false, protected, claim(nest(16)), nil)
	add("a non-shortest integer in the payload", false, protected, claim([]byte{0x18, 0x01}), nil)
	add("a non-shortest string length", false, protected, claim([]byte{0x78, 0x01, 'a'}), nil)
	add("a non-shortest integer in the protected header", false, append([]byte{protected[0], 0x18, 0x01}, protected[2:]...), payload, nil)
	// The consistency proof is a CBOR object of its own.
	var claims map[string]any
	require.NoError(t, cbor.Unmarshal(payload, &claims))
	require.Equal(t, payload, canonical(t, claims))
	proof := claims["consistency_proof"].([]byte)
	require.Equal(t, byte(0x84), proof[0])
	require.Less(t, int(proof[1]), 24, "tree-size-1 is a one-byte integer")
	claims["consistency_proof"] = append([]byte{0x84, 0x18}, proof[1:]...)
	add("a non-shortest integer in the consistency proof", false, protected, canonical(t, claims), nil)
	add("the undefined simple value in an unknown claim", true, protected, claim([]byte{0xf7}), nil)
	add("an integer below -2^63", false, protected, claim([]byte{0x3b, 0x80, 0, 0, 0, 0, 0, 0, 0}), nil)
	add("an indefinite-length array", false, protected, claim([]byte{0x9f, 0xff}), nil)
	add("a tag in an unknown claim", true, protected, claim([]byte{0xc1, 0x01}), nil)
	add("a tag holding a non-shortest integer", false, protected, claim([]byte{0xc1, 0x18, 0x01}), nil)
	add("a tag holding a map", true, protected, claim([]byte{0xd9, 0xff, 0xff, 0xa2, 0x61, 0x61, 0x00, 0x61, 0x62, 0x01}), nil)
	add("a tag holding a repeated map key", false, protected, claim([]byte{0xd9, 0xff, 0xff, 0xa2, 0x61, 0x61, 0x00, 0x61, 0x61, 0x01}), nil)
	add("a tag holding a tagged map key", false, protected, claim([]byte{0xd9, 0xff, 0xff, 0xa1, 0xd9, 0xd9, 0xf7, 0x00, 0x00}), nil)
	add("a tag the decoder would validate", true, protected, claim([]byte{0xc0, 0x00}), nil)
	add("a bignum tag holding nothing", false, protected, claim([]byte{0xc2, 0x40}), nil)
	add("the same number as an integer, not a bignum", true, protected, claim([]byte{0x00}), nil)
	add("text that is not UTF-8 in an unknown claim", false, protected, claim([]byte{0x61, 0xff}), nil)
	add("a tag holding text that is not UTF-8", false, protected, claim([]byte{0xc1, 0x61, 0xff}), nil)
	add("a tag in a tag", true, protected, claim([]byte{0xc1, 0xc1, 0x00}), nil)
	twice := append([]byte{payload[0] + 2, 0x61, 'x', 0x00, 0x61, 'x', 0x01}, payload[1:]...)
	add("two unknown claims with one name", false, protected, twice, nil)
	add("a one-byte simple value in an unknown claim", true, protected, claim([]byte{0xf8, 0x20}), nil)
	add("the integer -2^63", true, protected, claim([]byte{0x3b, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}), nil)
	add("a non-shortest outer tag", false, protected, payload, func(cose []byte) []byte {
		return append([]byte{0xd8, 0x12}, cose[1:]...)
	})
	add("a non-shortest outer array", false, protected, payload, func(cose []byte) []byte {
		return append([]byte{cose[0], 0x98, 0x04}, cose[2:]...)
	})
	// Every CBOR map of a checkpoint has integer or text keys and repeats none:
	// the protected and unprotected headers, the CWT claims, and a map inside a
	// header value or claim the verifier does not read.
	type pair [2][]byte
	encode := func(v any) []byte { return canonical(t, v) }
	rawMap := func(pairs ...pair) []byte {
		out := []byte{0xa0 | byte(len(pairs))}
		for _, p := range pairs {
			out = append(append(out, p[0]...), p[1]...)
		}
		return out
	}
	cwtPairs := []pair{{encode(1), encode("https://producer.example")}, {encode(2), encode("https://producer.example/logs/1")}}
	headerPairs := []pair{{encode(1), encode(-19)}, {encode(4), encode(public)}, {encode(15), rawMap(cwtPairs...)}}
	zero := encode(0)
	faults := []struct {
		why  string
		keys []pair
		ok   bool
	}{
		{"a byte string key", []pair{{encode([]byte{0}), zero}}, false},
		{"a float key", []pair{{{0xf9, 0x3e, 0x00}, zero}}, false},
		{"a boolean key", []pair{{{0xf4}, zero}}, false},
		{"a repeated integer key", []pair{{encode(99), zero}, {encode(99), encode(1)}}, false},
		{"a repeated text key", []pair{{encode("x"), zero}, {encode("x"), encode(1)}}, false},
		{"an integer key and the same text key", []pair{{encode(99), zero}, {encode(-99), encode(1)}, {encode("99"), encode(2)}}, true},
	}
	for _, f := range faults {
		extra := rawMap(f.keys...)
		// The header maps hold the faulty entries after the ones every checkpoint has,
		// in an order deterministic encoding allows.
		withExtra := func(base []pair) []pair { return append(append([]pair{}, base...), f.keys...) }
		add("protected header with "+f.why, f.ok, rawMap(withExtra(headerPairs)...), payload, nil)
		addUnprotected("unprotected header with "+f.why, f.ok, protected, extra, payload, nil)
		cwt := rawMap(withExtra(cwtPairs)...)
		add("CWT claims with "+f.why, f.ok, rawMap(headerPairs[0], headerPairs[1], pair{encode(15), cwt}), payload, nil)
		addUnprotected("unprotected CWT claims with "+f.why, f.ok, protected, rawMap(pair{encode(15), extra}), payload, nil)
		for _, nest := range []struct {
			name string
			wrap func([]byte) []byte
		}{{"unknown header value", func(m []byte) []byte { return m }}, {"unknown header value array", func(m []byte) []byte { return append([]byte{0x81}, m...) }}} {
			add("protected "+nest.name+" with "+f.why, f.ok, rawMap(append(append([]pair{}, headerPairs...), pair{encode(99), nest.wrap(extra)})...), payload, nil)
			addUnprotected("unprotected "+nest.name+" with "+f.why, f.ok, protected, rawMap(pair{encode(99), nest.wrap(extra)}), payload, nil)
		}
	}
	// A map inside an unknown claim of the payload.
	for _, f := range faults[:3] {
		add("unknown claim holding a map with "+f.why, false, protected, claim(rawMap(f.keys...)), nil)
		add("unknown claim holding an array of maps with "+f.why, false, protected, claim(append([]byte{0x81}, rawMap(f.keys...)...)), nil)
	}
	add("unknown claim holding a map with a repeated text key", false, protected, claim(rawMap(faults[4].keys...)), nil)
	add("unknown claim holding a map with an integer key and the same text key", true, protected, claim(rawMap(faults[5].keys...)), nil)
	return hex.EncodeToString(public), out
}

type signer func(t *testing.T, message []byte, context string) []byte

func mldsaKey(t *testing.T, params mldsa.Parameters, seed byte) (signer, []byte) {
	t.Helper()
	raw := make([]byte, mldsa.PrivateKeySize)
	for i := range raw {
		raw[i] = seed
	}
	key, err := mldsa.NewPrivateKey(params, raw)
	require.NoError(t, err)
	return func(t *testing.T, message []byte, context string) []byte {
		out, err := key.Sign(nil, message, &mldsa.Options{Context: context})
		require.NoError(t, err)
		return out
	}, key.PublicKey().Bytes()
}

func canonical(t *testing.T, value any) []byte {
	t.Helper()
	mode, err := cbor.CoreDetEncOptions().EncMode()
	require.NoError(t, err)
	out, err := mode.Marshal(value)
	require.NoError(t, err)
	return out
}

func thumbprint(t *testing.T, alg int, public []byte, sha384 bool) []byte {
	t.Helper()
	encoded := canonical(t, map[int]any{1: 7, 3: alg, -1: public})
	if sha384 {
		sum := sha512.Sum384(encoded)
		return sum[:]
	}
	sum := sha256.Sum256(encoded)
	return sum[:]
}

func signed(t *testing.T, sign signer, context string, protected, payload []byte) []byte {
	t.Helper()
	return sign(t, canonical(t, []any{"Signature1", protected, []byte{}, payload}), context)
}

func TestGenerateMLDSAFixtures(t *testing.T) {
	if os.Getenv("CLL_UPDATE_FIXTURES") == "" {
		t.Skip("set CLL_UPDATE_FIXTURES=1 to regenerate")
	}
	v, _, _ := continuityFixture(t)
	var cp2 cbor.Tag
	require.NoError(t, cbor.Unmarshal(unhex(t, v.Checkpoints["cp2"].COSE), &cp2))
	payload := cp2.Content.([]any)[2].([]byte)

	sign65, pub65 := mldsaKey(t, mldsa.MLDSA65(), 0x41)
	sign87, pub87 := mldsaKey(t, mldsa.MLDSA87(), 0x42)
	ts65, tsPub65 := mldsaKey(t, mldsa.MLDSA65(), 0x51)
	ts87, tsPub87 := mldsaKey(t, mldsa.MLDSA87(), 0x52)
	other65, _ := mldsaKey(t, mldsa.MLDSA65(), 0x61)
	other87, _ := mldsaKey(t, mldsa.MLDSA87(), 0x62)
	edKey := ed25519.NewKeyFromSeed(append(make([]byte, 31), 0x53))
	tsEd := func(_ *testing.T, message []byte, _ string) []byte { return ed25519.Sign(edKey, message) }

	// iat of the vectors' pos-continuity-checked case, so the time rules pass.
	const now = int64(1791853810)
	doc := mldsaDocument{
		Note:        "Generated by go/witness/mldsa_fixtures_test.go from fixed seeds; ML-DSA signing is hedged, so regenerating changes the signature bytes. Not a conformance vector set.",
		Now:         now,
		Policy:      v.Policy,
		Producers:   map[string]string{"ml-dsa-65": hex.EncodeToString(pub65), "ml-dsa-87": hex.EncodeToString(pub87)},
		Services:    map[string]string{"ts-65": hex.EncodeToString(tsPub65), "ts-87": hex.EncodeToString(tsPub87), "ts-ed": hex.EncodeToString(edKey.Public().(ed25519.PublicKey))},
		Checkpoints: map[string]mldsaCheckpoint{},
	}
	checkpointFor := func(why, producer string, alg int, kid []byte, sign signer, context string) (mldsaCheckpoint, []byte) {
		protected := canonical(t, map[int]any{1: alg, 4: kid, 15: map[int]any{1: "https://producer.example", 2: "https://producer.example/logs/1"}})
		message := canonical(t, []any{"Signature1", protected, []byte{}, payload})
		cose := canonical(t, cbor.Tag{Number: 18, Content: []any{protected, map[int]any{}, payload, sign(t, message, context)}})
		digest := sha256.Sum256(message)
		return mldsaCheckpoint{Why: why, Producer: producer, COSE: hex.EncodeToString(cose), Digest: hex.EncodeToString(digest[:])}, cose
	}
	for _, p := range []struct {
		name   string
		alg    int
		sign   signer
		public []byte
		other  []byte
	}{{"ml-dsa-65", -49, sign65, pub65, pub87}, {"ml-dsa-87", -50, sign87, pub87, pub65}} {
		kid := thumbprint(t, p.alg, p.public, false)
		good, cose := checkpointFor("valid", p.name, p.alg, kid, p.sign, "")
		doc.Checkpoints[p.name] = good
		for _, bad := range []struct {
			why     string
			alg     int
			kid     []byte
			context string
		}{
			{"kid is the SHA-384 thumbprint", p.alg, thumbprint(t, p.alg, p.public, true), ""},
			{"kid is another key's thumbprint", p.alg, thumbprint(t, p.alg, p.other, false), ""},
			{"kid is the raw public key", p.alg, p.public, ""},
			{"alg is the other parameter set", -99 - p.alg, kid, ""},
			{"alg is EdDSA", -8, kid, ""},
			{"signature has a non-empty context", p.alg, kid, "cll"},
		} {
			c, _ := checkpointFor(bad.why, p.name, bad.alg, bad.kid, p.sign, bad.context)
			doc.Refused = append(doc.Refused, c)
		}

		digest := unhex(t, good.Digest)
		entry := sha256.Sum256(cose)
		root := sha256.Sum256(append([]byte{0}, entry[:]...))
		receipt := func(why, service string, alg int, sign signer, context string, named []byte, counted bool) {
			protected := canonical(t, map[int]any{1: alg, 395: 1, 15: map[int]any{6: now}, int(witness.ContinuityLabel): []any{1, named}})
			unprotected := map[int]any{396: map[int]any{-1: []any{canonical(t, []any{1, 0, []any{}})}}}
			out := canonical(t, cbor.Tag{Number: 18, Content: []any{protected, unprotected, nil, signed(t, sign, context, protected, root[:])}})
			doc.Receipts = append(doc.Receipts, mldsaReceipt{Why: why, Producer: p.name, Service: service, Receipt: hex.EncodeToString(out), Counted: counted})
		}
		other := sha256.Sum256([]byte("another checkpoint"))
		receipt("ML-DSA-65 service", "ts-65", -49, ts65, "", digest, true)
		receipt("ML-DSA-87 service", "ts-87", -50, ts87, "", digest, true)
		receipt("Ed25519 service under -8", "ts-ed", -8, tsEd, "", digest, true)
		receipt("Ed25519 service under -19", "ts-ed", -19, tsEd, "", digest, true)
		receipt("names another checkpoint", "ts-65", -49, ts65, "", other[:], false)
		receipt("alg is the other parameter set", "ts-65", -50, ts65, "", digest, false)
		receipt("alg is EdDSA for an ML-DSA key", "ts-65", -8, ts65, "", digest, false)
		receipt("alg is ML-DSA for an Ed25519 key", "ts-ed", -49, tsEd, "", digest, false)
		receipt("signature has a non-empty context", "ts-87", -50, ts87, "cll", digest, false)
		receipt("signed by another service's key", "ts-87", -49, ts65, "", digest, false)
		receipt("signed by another ML-DSA-65 key", "ts-65", -49, other65, "", digest, false)
		receipt("signed by another ML-DSA-87 key", "ts-87", -50, other87, "", digest, false)
	}
	doc.EncodingProducer, doc.Encodings = mldsaEncodings(t, payload)
	out, err := json.MarshalIndent(doc, "", " ")
	require.NoError(t, err)
	for _, path := range append([]string{mldsaFixtures}, mldsaCopies...) {
		require.NoError(t, os.WriteFile(path, append(out, '\n'), 0o644))
	}
}
