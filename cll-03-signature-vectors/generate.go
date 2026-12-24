// SPDX-License-Identifier: Apache-2.0

// Command generate writes the checkpoint signature vectors of
// draft-mih-scitt-checkpointed-local-log-03 (Section "Signature Algorithms and
// Key Identifiers"): Ed25519, ML-DSA-65 and ML-DSA-87 checkpoints, the CNSA 2.0
// profile, and one-change negative cases.
//
// It uses the Go standard library only (crypto/mldsa, Go 1.27 or later) and
// imports none of this repository's packages, so the implementations are
// checked against these vectors rather than producing them. Every case is
// re-evaluated by the reference verifier below, written from the -03 text, and
// the run fails if its conclusion differs from the case's expectation.
//
//	go run cll-03-signature-vectors/generate.go          # write
//	go run cll-03-signature-vectors/generate.go -check   # verify every committed byte
//
// Run from the repository root.
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"hash"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

const (
	dir           = "cll-03-signature-vectors"
	mmrVectors    = "mmr-profile-01-vectors/vectors.json"
	sha384Vectors = "mmr-sha384-vectors/vectors.json"
)

// The pinned copies the implementation tests read; -check fails if either
// differs from vectors.json by a byte.
var pinned = []string{"go/checkpoint/testdata/cll03_signature_vectors.json"}

// COSE codepoints, each checked against the IANA COSE registries
// (RFC 9052 Section 3.1 and 7.1; RFC 9864 Section 2.2; RFC 9964 Section 8.1).
const (
	algEdDSA    = -8  // EdDSA, polymorphic (RFC 9053); Deprecated by RFC 9864
	algEd25519  = -19 // Ed25519, fully specified (RFC 9864)
	algMLDSA44  = -48 // ML-DSA-44 (RFC 9964), not in the verify set
	algMLDSA65  = -49 // ML-DSA-65 (RFC 9964)
	algMLDSA87  = -50 // ML-DSA-87 (RFC 9964)
	ktyOKP      = 1
	ktyAKP      = 7
	crvEd25519  = 6
	hdrAlg      = 1
	hdrKid      = 4
	hdrCWT      = 15
	keyKty      = 1
	keyAlg      = 3
	keyCrvOrPub = -1 // OKP crv; AKP pub (RFC 9964 Section 8.1.3.1)
	keyOKPx     = -2
	cwtIss      = 1
	cwtSub      = 2
	tagSign1    = 18
)

const (
	profileDefault = "default"
	profileCNSA2   = "cnsa2"
)

// The node value size of each profile's log hash: MMR_SHA256 (32) by
// default, MMR_SHA384 (48) under CNSA 2.0.
var nodeSize = map[string]int{profileDefault: 32, profileCNSA2: 48}

// Signature length for each algorithm: RFC 8032 Section 5.1.6 for Ed25519 and
// RFC 9964 Table 1 for ML-DSA.
// Public key length for each ML-DSA parameter set (RFC 9964 Table 1).
var pubLen = map[int64]int{algMLDSA44: 1312, algMLDSA65: 1952, algMLDSA87: 2592}

var sigLen = map[int64]int{algEdDSA: 64, algEd25519: 64, algMLDSA44: 2420, algMLDSA65: 3309, algMLDSA87: 4627}

// RFC 9964 Appendix A.2: the COSE kid (SHA-256 COSE Key Thumbprint) of the
// ML-DSA key with the all-zero seed, for each parameter set. Reproduced on
// every run.
var rfc9964Kids = []struct {
	alg int64
	kid string
}{
	{algMLDSA44, "b8969ab4b37da9f0684e42647eb8a0be8b5b661ebf5d76f0583bf5b8d3a8059a"},
	{algMLDSA65, "b788acf242f1f1d6532926d816e76e1636874267f2a48c84c4e65789ab80cc02"},
	{algMLDSA87, "d9bc439f97bd6d4093e68f0f3fcf09c9a97adf888ed7308dd565247a166cb4fa"},
}

// ---------------------------------------------------------------------------
// Deterministic CBOR (RFC 8949 Section 4.2.1), the subset these vectors need.

type cmap []kv // a map; encode sorts its keys by their encoded bytes
type kv struct {
	k, v any
}

func head(major byte, n uint64) []byte {
	m := major << 5
	switch {
	case n < 24:
		return []byte{m | byte(n)}
	case n < 1<<8:
		return []byte{m | 24, byte(n)}
	case n < 1<<16:
		return []byte{m | 25, byte(n >> 8), byte(n)}
	case n < 1<<32:
		return []byte{m | 26, byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)}
	}
	b := []byte{m | 27}
	for i := 7; i >= 0; i-- {
		b = append(b, byte(n>>(8*i)))
	}
	return b
}

func enc(v any) []byte {
	switch x := v.(type) {
	case int:
		return enc(int64(x))
	case int64:
		if x >= 0 {
			return head(0, uint64(x))
		}
		return head(1, uint64(-1-x))
	case uint64:
		return head(0, x)
	case []byte:
		return append(head(2, uint64(len(x))), x...)
	case string:
		return append(head(3, uint64(len(x))), x...)
	case []any:
		out := head(4, uint64(len(x)))
		for _, e := range x {
			out = append(out, enc(e)...)
		}
		return out
	case cmap:
		type pair struct{ k, v []byte }
		ps := make([]pair, len(x))
		for i, e := range x {
			ps[i] = pair{enc(e.k), enc(e.v)}
		}
		sort.Slice(ps, func(i, j int) bool { return bytes.Compare(ps[i].k, ps[j].k) < 0 })
		out := head(5, uint64(len(x)))
		for i, p := range ps {
			if i > 0 && bytes.Equal(ps[i-1].k, p.k) {
				panic("duplicate map key")
			}
			out = append(append(out, p.k...), p.v...)
		}
		return out
	case tagged:
		return append(head(6, x.tag), enc(x.v)...)
	}
	panic(fmt.Sprintf("enc: %T", v))
}

type tagged struct {
	tag uint64
	v   any
}

// dec decodes one item and requires it to be deterministically encoded (it
// re-encodes to the same bytes) with nothing after it. Maps decode to
// map[any]any with int64 or string keys.
// errNotDeterministic marks well-formed CBOR that is not in the deterministic
// encoding (RFC 8949 Section 4.2.1).
var errNotDeterministic = errors.New("not deterministically encoded")

func dec(b []byte) (any, error) {
	v, n, err := dec1(b, 0)
	if err != nil {
		return nil, err
	}
	if n != len(b) {
		return nil, errors.New("trailing bytes")
	}
	return v, nil
}

func dec1(b []byte, depth int) (any, int, error) {
	if depth > 16 || len(b) == 0 {
		return nil, 0, errors.New("truncated or too deep")
	}
	major, ai := b[0]>>5, b[0]&31
	var n uint64
	i := 1
	switch {
	case ai < 24:
		n = uint64(ai)
	case ai <= 27:
		w := 1 << (ai - 24)
		if len(b) < 1+w {
			return nil, 0, errors.New("truncated head")
		}
		for _, c := range b[1 : 1+w] {
			n = n<<8 | uint64(c)
		}
		i += w
	default:
		return nil, 0, fmt.Errorf("%w: indefinite or reserved length", errNotDeterministic)
	}
	if !bytes.Equal(head(major, n), b[:i]) {
		return nil, 0, fmt.Errorf("%w: non-shortest head", errNotDeterministic)
	}
	switch major {
	case 0:
		if n > 1<<63-1 {
			return nil, 0, errors.New("integer out of range")
		}
		return int64(n), i, nil
	case 1:
		if n > 1<<63-1 {
			return nil, 0, errors.New("integer out of range")
		}
		return -1 - int64(n), i, nil
	case 2, 3:
		if uint64(len(b)-i) < n {
			return nil, 0, errors.New("truncated string")
		}
		s := b[i : i+int(n)]
		if major == 2 {
			return append([]byte(nil), s...), i + int(n), nil
		}
		return string(s), i + int(n), nil
	case 4:
		out := []any{}
		for range n {
			v, k, err := dec1(b[i:], depth+1)
			if err != nil {
				return nil, 0, err
			}
			out, i = append(out, v), i+k
		}
		return out, i, nil
	case 5:
		out := map[any]any{}
		var prev []byte
		for range n {
			k, kn, err := dec1(b[i:], depth+1)
			if err != nil {
				return nil, 0, err
			}
			kb := b[i : i+kn]
			if prev != nil && bytes.Compare(prev, kb) >= 0 {
				return nil, 0, fmt.Errorf("%w: map keys not in deterministic order", errNotDeterministic)
			}
			prev, i = kb, i+kn
			v, vn, err := dec1(b[i:], depth+1)
			if err != nil {
				return nil, 0, err
			}
			switch k.(type) {
			case int64, string:
			default:
				return nil, 0, errors.New("map key type")
			}
			out[k], i = v, i+vn
		}
		return out, i, nil
	case 6:
		v, k, err := dec1(b[i:], depth+1)
		if err != nil {
			return nil, 0, err
		}
		return tagged{n, v}, i + k, nil
	}
	return nil, 0, errors.New("unsupported major type")
}

// ---------------------------------------------------------------------------
// Keys, key identifiers and COSE_Sign1.

// Key is the verifier's trust input: a public COSE_Key.
type Key struct {
	Kty int64  `json:"kty"`
	Alg int64  `json:"alg,omitempty"` // AKP only (RFC 9964 Section 3: REQUIRED)
	Crv int64  `json:"crv,omitempty"` // OKP only
	Pub string `json:"pub"`           // hex: OKP x, or AKP pub
}

func (k Key) pub() []byte { b, _ := hex.DecodeString(k.Pub); return b }

// coseKey is the public COSE_Key with only the required parameters: for AKP
// those of RFC 9964 Section 6, which is the COSE Key Thumbprint input
// (RFC 9679 Section 3).
func (k Key) coseKey() []byte {
	if k.Kty == ktyAKP {
		return enc(cmap{{keyKty, ktyAKP}, {keyAlg, k.Alg}, {keyCrvOrPub, k.pub()}})
	}
	return enc(cmap{{keyKty, ktyOKP}, {keyCrvOrPub, k.Crv}, {keyOKPx, k.pub()}})
}

// kid is the key identifier -03 requires for a key under a profile: the raw
// public key for OKP; for AKP the COSE Key Thumbprint, with SHA-256 by
// default and SHA-384 under the CNSA 2.0 profile.
func kid(k Key, profile string) []byte {
	if k.Kty == ktyOKP {
		return k.pub()
	}
	var h hash.Hash = sha256.New()
	if profile == profileCNSA2 {
		h = sha512.New384()
	}
	h.Write(k.coseKey())
	return h.Sum(nil)
}

func sigStructure(protected, payload []byte) []byte {
	return enc([]any{"Signature1", protected, []byte{}, payload})
}

func sign1(protected, payload, sig []byte) []byte {
	return enc(tagged{tagSign1, []any{protected, cmap{}, payload, sig}})
}

func protectedHeader(alg int64, kid []byte, logSub string) []byte {
	return enc(cmap{{hdrAlg, alg}, {hdrKid, kid}, {hdrCWT, cmap{{cwtIss, iss}, {cwtSub, logSub}}}})
}

const (
	iss = "https://producer.example"
	sub = "https://producer.example/logs/1"
	// sub384 is the log identity of the MMR_SHA384 chain: -05 makes a change
	// of log hash a new log, so the two chains do not share an identity.
	sub384 = "https://producer.example/logs/1-sha384"
)

// ---------------------------------------------------------------------------
// Reference verifier, written from -03 "Signature Algorithms and Key
// Identifiers", and the parts of checks 1, 2 and 4 of "Checking a Checkpoint"
// that the cases isolate: CWT_Claims with text iss and sub in the protected
// header (check 1), a deterministically encoded payload (check 2: the
// claims are a deterministically encoded CBOR map) and the
// commitment lengths (check 4). It returns the failure code of the first rule
// broken, or "" when those checks pass.

func verify(cose []byte, key Key, profile string) string {
	item, err := dec(cose)
	if err != nil {
		return "cose-malformed"
	}
	t, ok := item.(tagged)
	arr, ok2 := t.v.([]any)
	if !ok || !ok2 || t.tag != tagSign1 || len(arr) != 4 {
		return "cose-malformed"
	}
	protected, ok1 := arr[0].([]byte)
	payload, ok2 := arr[2].([]byte)
	sig, ok3 := arr[3].([]byte)
	if _, ok4 := arr[1].(map[any]any); !ok1 || !ok2 || !ok3 || !ok4 {
		return "cose-malformed"
	}
	hv, err := dec(protected)
	hdr, ok := hv.(map[any]any)
	if err != nil || !ok {
		return "cose-malformed"
	}
	alg, _ := hdr[int64(hdrAlg)].(int64)
	allowed := map[int64]bool{algEd25519: true, algEdDSA: true, algMLDSA65: true, algMLDSA87: true}
	if profile == profileCNSA2 {
		allowed = map[int64]bool{algMLDSA87: true}
	}
	if !allowed[alg] {
		return "alg-not-accepted"
	}
	switch alg {
	case algEd25519, algEdDSA:
		if key.Kty != ktyOKP || key.Crv != crvEd25519 || len(key.pub()) != ed25519.PublicKeySize {
			return "alg-key-mismatch"
		}
	default:
		if key.Kty != ktyAKP || key.Alg != alg || len(key.pub()) != pubLen[alg] {
			return "alg-key-mismatch"
		}
	}
	if k, _ := hdr[int64(hdrKid)].([]byte); !bytes.Equal(k, kid(key, profile)) {
		return "kid-mismatch"
	}
	if len(sig) != sigLen[alg] {
		return "signature-length"
	}
	tbs := sigStructure(protected, payload)
	switch alg {
	case algEd25519, algEdDSA:
		if !ed25519.Verify(key.pub(), tbs, sig) {
			return "signature-invalid"
		}
	default:
		params := mldsa.MLDSA65()
		if alg == algMLDSA87 {
			params = mldsa.MLDSA87()
		}
		pk, err := mldsa.NewPublicKey(params, key.pub())
		if err != nil {
			return "alg-key-mismatch"
		}
		// The context is empty (RFC 9964 Section 5).
		if mldsa.Verify(pk, tbs, sig, nil) != nil {
			return "signature-invalid"
		}
	}
	cwt, _ := hdr[int64(hdrCWT)].(map[any]any)
	_, issOK := cwt[int64(cwtIss)].(string)
	_, subOK := cwt[int64(cwtSub)].(string)
	if !issOK || !subOK {
		return "claims-missing"
	}
	if _, err := dec(payload); errors.Is(err, errNotDeterministic) {
		return "payload-not-deterministic"
	}
	return commitmentLengths(payload, profile)
}

// commitmentLengths is check 4 of "Checking a Checkpoint" (-03, with the CNSA 2.0 log hash of -05): commitment and
// prev_commitment are the profile's node value size times the number of
// peaks of log_size and prev_size.
func commitmentLengths(payload []byte, profile string) string {
	v, err := dec(payload)
	claims, ok := v.(map[any]any)
	if err != nil || !ok {
		return "payload-malformed"
	}
	for _, f := range [][2]string{{"log_size", "commitment"}, {"prev_size", "prev_commitment"}} {
		size, ok1 := claims[f[0]].(int64)
		c, ok2 := claims[f[1]].([]byte)
		peaks, ok3 := mmrPeaks(size)
		if !ok1 || !ok2 || !ok3 {
			return "payload-malformed"
		}
		if len(c) != nodeSize[profile]*peaks {
			return "commitment-length"
		}
	}
	return ""
}

// mmrPeaks is the number of peaks of a complete MMR of size nodes, false if
// size is not a complete MMR size.
func mmrPeaks(size int64) (int, bool) {
	if size < 0 {
		return 0, false
	}
	peaks := 0
	for h := 62; h >= 0 && size > 0; h-- {
		if t := int64(1)<<(h+1) - 1; t <= size {
			size -= t
			peaks++
		}
	}
	return peaks, size == 0
}

// ---------------------------------------------------------------------------
// Signers. Every key is derived from a fixed seed, and every signature is
// deterministic (RFC 8032; FIPS 204 Algorithm 2 with rnd = 0 via
// SignDeterministic), so cose_hex is a byte-exact pin.

type signer struct {
	name string
	key  Key
	sign func(msg []byte, ctx string) []byte
}

// resign signs payload under protected with s and returns the protected
// header and the COSE_Sign1, both hex.
func resign(s signer, protected, payload []byte) (string, string) {
	sig := s.sign(sigStructure(protected, payload), "")
	return hex.EncodeToString(protected), hex.EncodeToString(sign1(protected, payload, sig))
}

// nonMinimalLogSize rewrites the log_size value of a claims map in a head
// one size wider than deterministic CBOR allows; the map is otherwise
// unchanged.
func nonMinimalLogSize(payload []byte) []byte {
	key := enc("log_size")
	i := bytes.Index(payload, key)
	if i < 0 || payload[i+len(key)] != 0x18 {
		fail("log_size is not a one-byte-head integer in the payload")
	}
	j := i + len(key)
	out := append([]byte(nil), payload[:j]...)
	out = append(out, 0x19, 0x00, payload[j+1])
	return append(out, payload[j+2:]...)
}

// relabel is key with its AKP alg parameter replaced: the same pub claimed
// for another parameter set.
func relabel(k Key, alg int64) Key { k.Alg = alg; return k }

func seed(b byte) []byte { return bytes.Repeat([]byte{b}, 32) }

const seedByte = 0x07 // as in ../cll-02-vectors/ and ../checkpoint-conformance-vectors/

func edSigner() signer {
	priv := ed25519.NewKeyFromSeed(seed(seedByte))
	pub := priv.Public().(ed25519.PublicKey)
	return signer{"ed25519", Key{Kty: ktyOKP, Crv: crvEd25519, Pub: hex.EncodeToString(pub)},
		func(m []byte, _ string) []byte { return ed25519.Sign(priv, m) }}
}

func mlSigner(alg int64, s []byte) signer {
	params := map[int64]mldsa.Parameters{algMLDSA44: mldsa.MLDSA44(), algMLDSA65: mldsa.MLDSA65(), algMLDSA87: mldsa.MLDSA87()}[alg]
	sk, err := mldsa.NewPrivateKey(params, s)
	must(err)
	name := map[int64]string{algMLDSA44: "ml-dsa-44", algMLDSA65: "ml-dsa-65", algMLDSA87: "ml-dsa-87"}[alg]
	return signer{name, Key{Kty: ktyAKP, Alg: alg, Pub: hex.EncodeToString(sk.PublicKey().Bytes())},
		func(m []byte, ctx string) []byte {
			sig, err := sk.SignDeterministic(m, &mldsa.Options{Context: ctx})
			must(err)
			return sig
		}}
}

// ---------------------------------------------------------------------------
// Payloads: a two-checkpoint chain over the wg-mmr39 log of
// ../mmr-profile-01-vectors/, so node values are -03 node values (-05 for the MMR_SHA384 log).

type mmrLog struct {
	Name        string `json:"name"`
	MMRSize     uint64 `json:"mmr_size"`
	LeafCount   uint64 `json:"leaf_count"`
	Commitment  string `json:"commitment"`
	Consistency []struct {
		TreeSize1    uint64   `json:"tree_size_1"`
		TreeSize2    uint64   `json:"tree_size_2"`
		Accumulator1 []string `json:"accumulator_1"`
		Content      string   `json:"consistency_proof_content"`
	} `json:"consistency"`
}

type Payload struct {
	ID     string         `json:"id"`
	Claims map[string]any `json:"claims"`
	Hex    string         `json:"payload_hex"`
}

func readLog(path string, pick func(raw []byte) *mmrLog) *mmrLog {
	raw, err := os.ReadFile(path)
	must(err)
	log := pick(raw)
	if log == nil {
		fail("log not found in %s", path)
	}
	return log
}

// chain is a two-checkpoint chain over log: cp1 at size 11 and cp2 at the
// log's size with the 11 -> size consistency proof. prevCommit, when not nil,
// replaces cp2's prev_commitment (a checkpoint that mixes hashes).
func chain(id1, id2 string, log *mmrLog, prevCommit []byte) []Payload {
	const prev = 11
	var acc1 []string
	var proof string
	for _, c := range log.Consistency {
		if c.TreeSize1 == prev && c.TreeSize2 == log.MMRSize {
			acc1, proof = c.Accumulator1, c.Content
		}
	}
	if proof == "" {
		fail("%s has no consistency case %d -> %d", log.Name, prev, log.MMRSize)
	}
	commit1 := unhex(strings.Join(acc1, ""))
	if prevCommit == nil {
		prevCommit = commit1
	}
	mk := func(id string, claims cmap, view map[string]any) Payload {
		return Payload{ID: id, Claims: view, Hex: hex.EncodeToString(enc(claims))}
	}
	var out []Payload
	if id1 != "" {
		out = append(out, mk(id1,
			cmap{{"kind", "cll-checkpoint"}, {"log_size", prev}, {"leaf_count", 7}, {"commitment", commit1},
				{"prev_size", 0}, {"prev_commitment", []byte{}}, {"issued_at", "2026-12-06T00:00:00Z"}, {"cadence", 3600}},
			map[string]any{"kind": "cll-checkpoint", "log_size": prev, "leaf_count": 7, "commitment": hex.EncodeToString(commit1),
				"prev_size": 0, "prev_commitment": "", "issued_at": "2026-12-06T00:00:00Z", "cadence": 3600}))
	}
	return append(out, mk(id2,
		cmap{{"kind", "cll-checkpoint"}, {"log_size", log.MMRSize}, {"leaf_count", log.LeafCount}, {"commitment", unhex(log.Commitment)},
			{"prev_size", prev}, {"prev_commitment", prevCommit}, {"consistency_proof", unhex(proof)},
			{"issued_at", "2026-12-06T01:00:00Z"}, {"cadence", 3600}},
		map[string]any{"kind": "cll-checkpoint", "log_size": log.MMRSize, "leaf_count": log.LeafCount, "commitment": log.Commitment,
			"prev_size": prev, "prev_commitment": hex.EncodeToString(prevCommit), "consistency_proof": proof,
			"issued_at": "2026-12-06T01:00:00Z", "cadence": 3600}))
}

// payloads: cp1 and cp2 over the MMR_SHA256 wg-mmr39 log of
// ../mmr-profile-01-vectors/; cp1-sha384 and cp2-sha384 over the MMR_SHA384
// sha384-mmr39 log of ../mmr-sha384-vectors/ (the same entries' log under
// SHA-384); and cp2-mixed, cp2-sha384 with the MMR_SHA256 prev_commitment.
func payloads() []Payload {
	l256 := readLog(mmrVectors, func(raw []byte) *mmrLog {
		var v struct {
			Logs []mmrLog `json:"logs"`
		}
		must(json.Unmarshal(raw, &v))
		for i := range v.Logs {
			if v.Logs[i].Name == "wg-mmr39" {
				return &v.Logs[i]
			}
		}
		return nil
	})
	l384 := readLog(sha384Vectors, func(raw []byte) *mmrLog {
		var v struct {
			Identifier string  `json:"identifier"`
			Log        *mmrLog `json:"log"`
		}
		must(json.Unmarshal(raw, &v))
		if v.Identifier != "MMR_SHA384" {
			return nil
		}
		return v.Log
	})
	ps := chain("cp1", "cp2", l256, nil)
	ps = append(ps, chain("cp1-sha384", "cp2-sha384", l384, nil)...)
	cp1 := unhex(ps[0].Claims["commitment"].(string))
	return append(ps, chain("", "cp2-mixed", l384, cp1)...)
}

// ---------------------------------------------------------------------------
// Cases.

type Case struct {
	ID          string `json:"id"`
	Description string `json:"description"`
	Profile     string `json:"profile"`
	Payload     string `json:"payload"`
	Alg         int64  `json:"alg"`
	Key         Key    `json:"key"`
	CoseKey     string `json:"cose_key,omitempty"`
	Kid         string `json:"kid"`
	Protected   string `json:"protected_hex"`
	SigLen      int    `json:"signature_length"`
	Cose        string `json:"cose_hex"`
	Expect      string `json:"expect"` // "valid", or the failure code
}

func build() map[string]any {
	ps := payloads()
	byID := map[string]Payload{}
	for _, p := range ps {
		byID[p.ID] = p
	}
	ed := edSigner()
	m65 := mlSigner(algMLDSA65, seed(seedByte))
	m87 := mlSigner(algMLDSA87, seed(seedByte))
	m44 := mlSigner(algMLDSA44, seed(seedByte))

	mk := func(id, desc, profile, payload string, alg int64, s signer, trust Key, kidv []byte, mutate func([]byte) []byte, ctx, expect string) Case {
		logSub := sub
		if strings.Contains(payload, "sha384") || strings.Contains(payload, "mixed") {
			logSub = sub384
		}
		prot := protectedHeader(alg, kidv, logSub)
		pl := unhex(byID[payload].Hex)
		sig := s.sign(sigStructure(prot, pl), ctx)
		if mutate != nil {
			sig = mutate(sig)
		}
		c := Case{ID: id, Description: desc, Profile: profile, Payload: payload, Alg: alg, Key: trust,
			Kid: hex.EncodeToString(kidv), Protected: hex.EncodeToString(prot), SigLen: len(sig),
			Cose: hex.EncodeToString(sign1(prot, pl, sig)), Expect: expect}
		if trust.Kty == ktyAKP {
			c.CoseKey = hex.EncodeToString(trust.coseKey())
		}
		return c
	}
	var cases []Case
	for _, p := range []string{"cp1", "cp2"} {
		cases = append(cases,
			mk("ml-dsa-65-"+p, "ML-DSA-65, the signer default; kid = SHA-256 COSE Key Thumbprint", profileDefault, p, algMLDSA65, m65, m65.key, kid(m65.key, profileDefault), nil, "", "valid"),
			mk("ml-dsa-87-"+p, "ML-DSA-87 under the default profile; kid = SHA-256 COSE Key Thumbprint", profileDefault, p, algMLDSA87, m87, m87.key, kid(m87.key, profileDefault), nil, "", "valid"),
			mk("cnsa2-ml-dsa-87-"+p, "CNSA 2.0 profile: ML-DSA-87, kid = SHA-384 COSE Key Thumbprint, over the MMR_SHA384 log", profileCNSA2, p+"-sha384", algMLDSA87, m87, m87.key, kid(m87.key, profileCNSA2), nil, "", "valid"),
			mk("ed25519-19-"+p, "Ed25519 under the fully specified identifier -19; kid = raw public key", profileDefault, p, algEd25519, ed, ed.key, kid(ed.key, profileDefault), nil, "", "valid"),
			mk("ed25519-8-"+p, "Ed25519 under the polymorphic identifier -8 with an OKP Ed25519 key", profileDefault, p, algEdDSA, ed, ed.key, kid(ed.key, profileDefault), nil, "", "valid"),
		)
	}
	truncate := func(s []byte) []byte { return s[:len(s)-1] }
	flip := func(s []byte) []byte { s = append([]byte(nil), s...); s[len(s)/2] ^= 0x01; return s }
	extend := func(s []byte) []byte { return append(append([]byte(nil), s...), 0) }
	cases = append(cases,
		mk("fail-ml-dsa-65-with-okp-key", "alg -49 in the header, the key is OKP Ed25519 and the kid its raw key", profileDefault, "cp2", algMLDSA65, ed, ed.key, kid(ed.key, profileDefault), nil, "", "alg-key-mismatch"),
		mk("fail-ed25519-with-akp-key", "alg -19 in the header, the trusted key is AKP ML-DSA-65", profileDefault, "cp2", algEd25519, m65, m65.key, kid(m65.key, profileDefault), nil, "", "alg-key-mismatch"),
		mk("fail-ml-dsa-level-mismatch", "alg -49 in the header, the AKP key's alg is -50", profileDefault, "cp2", algMLDSA65, m87, m87.key, kid(m87.key, profileDefault), nil, "", "alg-key-mismatch"),
		mk("fail-akp-key-alg-label", "alg -49 in the header and a valid ML-DSA-65 signature, but the trusted AKP key labels the same pub with alg -50 (RFC 9964 Section 7.4)", profileDefault, "cp2", algMLDSA65, m65, relabel(m65.key, algMLDSA87), kid(relabel(m65.key, algMLDSA87), profileDefault), nil, "", "alg-key-mismatch"),
		mk("fail-ml-dsa-65-truncated-signature", "ML-DSA-65 signature one byte short (3308)", profileDefault, "cp2", algMLDSA65, m65, m65.key, kid(m65.key, profileDefault), truncate, "", "signature-length"),
		mk("fail-ml-dsa-87-truncated-signature", "ML-DSA-87 signature one byte short (4626)", profileDefault, "cp2", algMLDSA87, m87, m87.key, kid(m87.key, profileDefault), truncate, "", "signature-length"),
		mk("fail-ml-dsa-65-extended-signature", "ML-DSA-65 signature with one byte appended (3310)", profileDefault, "cp2", algMLDSA65, m65, m65.key, kid(m65.key, profileDefault), extend, "", "signature-length"),
		mk("fail-ml-dsa-65-tampered-signature", "ML-DSA-65 signature with one bit flipped", profileDefault, "cp2", algMLDSA65, m65, m65.key, kid(m65.key, profileDefault), flip, "", "signature-invalid"),
		mk("fail-ed25519-tampered-signature", "Ed25519 (-19) signature with one bit flipped", profileDefault, "cp2", algEd25519, ed, ed.key, kid(ed.key, profileDefault), flip, "", "signature-invalid"),
		mk("fail-ml-dsa-65-nonempty-context", "ML-DSA-65 signed with context \"cll\"; RFC 9964 requires the empty context", profileDefault, "cp2", algMLDSA65, m65, m65.key, kid(m65.key, profileDefault), nil, "cll", "signature-invalid"),
		mk("fail-ml-dsa-44-not-accepted", "ML-DSA-44 (-48) is not in the verify set", profileDefault, "cp2", algMLDSA44, m44, m44.key, kid(m44.key, profileDefault), nil, "", "alg-not-accepted"),
		mk("fail-akp-kid-raw-key", "ML-DSA-65 with the raw public key as kid instead of the thumbprint", profileDefault, "cp2", algMLDSA65, m65, m65.key, m65.key.pub(), nil, "", "kid-mismatch"),
		mk("fail-default-kid-sha384", "default profile, ML-DSA-87 with the SHA-384 (CNSA 2.0) thumbprint as kid", profileDefault, "cp2", algMLDSA87, m87, m87.key, kid(m87.key, profileCNSA2), nil, "", "kid-mismatch"),
		mk("fail-cnsa2-kid-sha256", "CNSA 2.0 profile, ML-DSA-87 with the SHA-256 thumbprint as kid", profileCNSA2, "cp2-sha384", algMLDSA87, m87, m87.key, kid(m87.key, profileDefault), nil, "", "kid-mismatch"),
		mk("fail-cnsa2-ml-dsa-65", "CNSA 2.0 profile accepts ML-DSA-87 only", profileCNSA2, "cp2-sha384", algMLDSA65, m65, m65.key, kid(m65.key, profileCNSA2), nil, "", "alg-not-accepted"),
		mk("fail-cnsa2-ed25519", "CNSA 2.0 profile accepts ML-DSA-87 only", profileCNSA2, "cp2-sha384", algEd25519, ed, ed.key, kid(ed.key, profileCNSA2), nil, "", "alg-not-accepted"),
		mk("fail-cnsa2-sha256-log", "CNSA 2.0 profile, a valid ML-DSA-87 checkpoint over the MMR_SHA256 log: 32 bytes per peak, not 48", profileCNSA2, "cp2", algMLDSA87, m87, m87.key, kid(m87.key, profileCNSA2), nil, "", "commitment-length"),
		mk("fail-default-sha384-log", "default profile, a valid ML-DSA-87 checkpoint over the MMR_SHA384 log: 48 bytes per peak, not 32", profileDefault, "cp2-sha384", algMLDSA87, m87, m87.key, kid(m87.key, profileDefault), nil, "", "commitment-length"),
		mk("fail-cnsa2-mixed-hashes", "CNSA 2.0 profile, a valid ML-DSA-87 checkpoint whose commitment is MMR_SHA384 and prev_commitment MMR_SHA256", profileCNSA2, "cp2-mixed", algMLDSA87, m87, m87.key, kid(m87.key, profileCNSA2), nil, "", "commitment-length"),
	)
	// Two refusals suggested by Justin Dobson (sebbi.pro) in his run record of
	// 2026-12-10 against 78343b59fd4084b576006857b50679818531c0b5 (checkpointed-local-log #272, #304): each
	// carries a valid Ed25519 (-19) signature over its own bytes, so only the
	// rule named fails.
	noClaims := mk("fail-cwt-claims-missing", "Ed25519 (-19), valid signature, but the protected header has no CWT_Claims (label 15): check 1 of Checking a Checkpoint. Suggested by Justin Dobson (78343b59fd4084b576006857b50679818531c0b5, #304)", profileDefault, "cp2", algEd25519, ed, ed.key, kid(ed.key, profileDefault), nil, "", "claims-missing")
	noClaims.Protected, noClaims.Cose = resign(ed, enc(cmap{{hdrAlg, algEd25519}, {hdrKid, kid(ed.key, profileDefault)}}), unhex(byID["cp2"].Hex))
	nonDet := mk("fail-payload-not-deterministic", "Ed25519 (-19), valid signature over a payload that is cp2 with log_size written in a two-byte head (0x19 0x00 0x27) where deterministic CBOR needs one (0x18 0x27): check 2 of Checking a Checkpoint. Suggested by Justin Dobson (78343b59fd4084b576006857b50679818531c0b5, #304)", profileDefault, "cp2", algEd25519, ed, ed.key, kid(ed.key, profileDefault), nil, "", "payload-not-deterministic")
	nonDetPayload := byID["cp2"]
	nonDetPayload.ID, nonDetPayload.Hex = "cp2-not-deterministic", hex.EncodeToString(nonMinimalLogSize(unhex(nonDetPayload.Hex)))
	ps = append(ps, nonDetPayload)
	nonDet.Payload = nonDetPayload.ID
	nonDet.Protected, nonDet.Cose = resign(ed, protectedHeader(algEd25519, kid(ed.key, profileDefault), sub), unhex(nonDetPayload.Hex))
	cases = append(cases, noClaims, nonDet)
	for i := range cases {
		c := &cases[i]
		got := verify(unhex(c.Cose), c.Key, c.Profile)
		if got == "" {
			got = "valid"
		}
		if got != c.Expect {
			fail("%s: reference verifier says %q, case expects %q", c.ID, got, c.Expect)
		}
	}
	var kats []map[string]any
	for _, k := range rfc9964Kids {
		s := mlSigner(k.alg, make([]byte, 32))
		got := hex.EncodeToString(kid(s.key, profileDefault))
		if got != k.kid {
			fail("RFC 9964 Appendix A.2 kid for alg %d: got %s, want %s", k.alg, got, k.kid)
		}
		kats = append(kats, map[string]any{"alg": k.alg, "seed": strings.Repeat("00", 32), "kid": k.kid})
	}
	return map[string]any{
		"draft":          "draft-mih-scitt-checkpointed-local-log-03",
		"cnsa2_log_hash": "draft-mih-scitt-checkpointed-local-log-05: the CNSA 2.0 profile's log is MMR_SHA384, so its commitment is 48 bytes per peak",
		"section":        "Signature Algorithms and Key Identifiers",
		"conventions": map[string]any{
			"cbor":         "RFC 8949 Section 4.2.1 deterministic encoding",
			"cose":         "COSE_Sign1 (RFC 9052), tag 18, empty unprotected header, external_aad empty",
			"protected":    "{1: alg, 4: kid, 15: {1: iss, 2: sub}}",
			"log_identity": map[string]any{"iss": iss, "sub": sub, "sub_mmr_sha384": sub384},
			"keys":         "every key from the 32-byte seed 0x07 x 32: Ed25519 (RFC 8032), ML-DSA (FIPS 204 KeyGen from seed)",
			"signatures":   "deterministic: Ed25519; ML-DSA with rnd = 0 (Go crypto/mldsa SignDeterministic) and the empty context",
			"kid":          "OKP: raw public key; AKP: COSE Key Thumbprint (RFC 9679) of {1: 7, 3: alg, -1: pub} (RFC 9964 Section 6), SHA-256, or SHA-384 under the cnsa2 profile",
			"profiles":     map[string]any{profileDefault: []int64{algEd25519, algEdDSA, algMLDSA65, algMLDSA87}, profileCNSA2: []int64{algMLDSA87}},
			"payloads":     "cp1 at size 11 and cp2 at size 39 with the 11 -> 39 consistency proof: over the MMR_SHA256 wg-mmr39 log of ../mmr-profile-01-vectors/ (cp1, cp2) and the MMR_SHA384 sha384-mmr39 log of ../mmr-sha384-vectors/ (cp1-sha384, cp2-sha384); cp2-mixed is cp2-sha384 with the MMR_SHA256 prev_commitment of cp1",
			"node_size":    nodeSize,
		},
		"rfc9964_kids": kats,
		"payloads":     ps,
		"cases":        cases,
	}
}

// ---------------------------------------------------------------------------

func main() {
	check := flag.Bool("check", false, "verify committed files instead of writing them")
	flag.Parse()
	out, err := json.MarshalIndent(build(), "", " ")
	must(err)
	out = append(out, '\n')
	sum := sha256.Sum256(out)
	sums := []byte(hex.EncodeToString(sum[:]) + "  vectors.json\n")
	files := map[string][]byte{filepath.Join(dir, "vectors.json"): out, filepath.Join(dir, "SHA256SUMS"): sums}
	for _, p := range pinned {
		files[p] = out
	}
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		if *check {
			got, err := os.ReadFile(n)
			if err != nil || !bytes.Equal(got, files[n]) {
				fail("%s differs from the generator output", n)
			}
			continue
		}
		must(os.MkdirAll(filepath.Dir(n), 0o755))
		must(os.WriteFile(n, files[n], 0o644))
	}
	fmt.Printf("ok: %s (sha256 %x)\n", filepath.Join(dir, "vectors.json"), sum)
}

func unhex(s string) []byte {
	b, err := hex.DecodeString(s)
	must(err)
	return b
}

func must(err error) {
	if err != nil {
		fail("%v", err)
	}
}

func fail(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "FAIL: "+format+"\n", args...)
	os.Exit(1)
}
