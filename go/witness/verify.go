package witness

// Receipt verification is an attributed Go adaptation of
// action-state-group/scitt-cose/scitt-cose-go-verify at
// 36ec13992287a463481d1b00ac2098f032f229b5 (Apache-2.0), with the decoding
// receipt encoding rule of action-state-group/agent-action-capsule
// go/witness/anchor.go (strictReceiptItem) at
// c4b83db74b311af1c2c816f8866a940bff4f2347, agent-action-capsule#523
// (BSD-3-Clause, Copyright (c) 2026 Action State Group, Inc.).

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"

	"github.com/action-state-group/checkpointed-local-log/go/checkpoint"
	"github.com/action-state-group/checkpointed-local-log/go/internal/ed25519strict"
	"github.com/fxamacker/cbor/v2"
	"github.com/veraison/go-cose"
)

const (
	headerAlg          = int64(1)
	headerCrit         = int64(2)
	headerCWTClaims    = int64(15)
	headerVDS          = int64(395)
	headerVDP          = int64(396)
	vdsRFC9162         = 1
	vdpInclusion       = int64(-1)
	maxTreeSize        = int64(1 << 62)
	maxInclusionProofs = 16
	maxAuditPath       = 64
	// maxReceiptDepth is the deepest nesting the receipt encoding rule allows.
	maxReceiptDepth = 16
)

// understoodLabels are the protected labels this verifier processes; a
// receipt marking any other label critical is refused.
var understoodLabels = map[uint64]bool{uint64(headerAlg): true, uint64(headerCrit): true, uint64(headerVDS): true, uint64(headerCWTClaims): true}

var (
	// receiptDecoding is the decode mode of the receipt encoding rule:
	// repeated keys, indefinite lengths, bignums and simple value 23
	// (undefined) are refused, and integers below -2^63 decode to big.Int,
	// which strictReceiptItem refuses. Arrays and maps are limited only by
	// the receipt size.
	receiptDecoding = func() cbor.DecMode {
		simple, err := cbor.NewSimpleValueRegistryFromDefaults(cbor.WithRejectedSimpleValue(23))
		if err != nil {
			panic(err)
		}
		return mustDecMode(cbor.DecOptions{
			DupMapKey:        cbor.DupMapKeyEnforcedAPF,
			IndefLength:      cbor.IndefLengthForbidden,
			IntDec:           cbor.IntDecConvertNone,
			BignumTag:        cbor.BignumTagForbidden,
			SimpleValues:     simple,
			MaxArrayElements: DefaultMaxResponseBytes,
			MaxMapPairs:      DefaultMaxResponseBytes,
		})
	}()
	deterministicEncoding = func() cbor.EncMode {
		mode, err := cbor.CoreDetEncOptions().EncMode()
		if err != nil {
			panic(err)
		}
		return mode
	}()
)

func mustDecMode(options cbor.DecOptions) cbor.DecMode {
	mode, err := options.DecMode()
	if err != nil {
		panic(err)
	}
	return mode
}

// ReceiptVerifier verifies RFC 9162 COSE receipts under a pinned authority key.
// A pass is about the receipt, in either form; it is not the checkpoint's
// verdict.
type ReceiptVerifier struct {
	public  ed25519.PublicKey
	trusted []checkpoint.TrustedSigner
}

// WithTrustedSigners returns a copy of the verifier that checks the signature
// of an ML-DSA checkpoint against signers the caller trusts for the log (see
// Client.WithTrustedSigners).
func (v *ReceiptVerifier) WithTrustedSigners(signers ...checkpoint.TrustedSigner) *ReceiptVerifier {
	next := *v
	next.trusted = slices.Clone(signers)
	return &next
}

// NewReceiptVerifier copies and pins the supplied Ed25519 authority key.
func NewReceiptVerifier(public ed25519.PublicKey) (*ReceiptVerifier, error) {
	if len(public) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("pinned Ed25519 authority key is required")
	}
	return &ReceiptVerifier{public: append(ed25519.PublicKey(nil), public...)}, nil
}

// Verify reports whether receipt is a proof of inclusion of statement under
// the pinned key. It says nothing about continuity; see Continuity.
func (v *ReceiptVerifier) Verify(statement []byte, receipt Receipt) error {
	_, _, err := v.verify(statement, receipt)
	return err
}

// verify is Verify, returning also the statement's record and the protected
// header bytes of the Receipt, which the verified signature covers.
func (v *ReceiptVerifier) verify(statement []byte, receipt Receipt) (checkpoint.Record, []byte, error) {
	fail := func(err error) (checkpoint.Record, []byte, error) { return checkpoint.Record{}, nil, err }
	if len(receipt.Bytes) == 0 || len(receipt.Bytes) > DefaultMaxResponseBytes {
		return fail(fmt.Errorf("receipt size is invalid"))
	}
	record, err := checkpoint.ParseRecord(statement)
	if err != nil {
		return fail(err)
	}
	if err := verifyCheckpointSignature(statement, record, v.trusted); err != nil {
		return fail(err)
	}
	entry, err := boundEntry(statement, record, receipt)
	if err != nil {
		return fail(err)
	}
	decoded, err := decodeReceipt(receipt.Bytes)
	if err != nil {
		return fail(err)
	}
	for _, proof := range decoded.proofs {
		root, ok := rootFromProof(entry, proof.index, proof.size, proof.path)
		if !ok || !ed25519strict.Verify(v.public, sigStructure(decoded.protected, root), decoded.signature) {
			continue
		}
		// The runner stores the response's position, so it must be the one
		// the verified proof carries.
		if proof.size != receipt.TreeSize || proof.index != receipt.LeafIndex {
			return fail(fmt.Errorf("receipt position mismatch"))
		}
		return record, decoded.protected, nil
	}
	return fail(fmt.Errorf("receipt signature did not verify over any reconstructed root"))
}

// boundEntry returns the logged entry of statement that receipt.EntryHash
// names. A service logs either the checkpoint digest (scheme "legacy") or
// SHA-256 of the statement with its unprotected header emptied (POST /entries,
// which names no scheme). The scheme is unsigned, so it is only a hint: when it
// is absent or unknown both forms are tried, and the Receipt's signature over
// its inclusion proof decides.
func boundEntry(statement []byte, record checkpoint.Record, receipt Receipt) ([]byte, error) {
	digest, err := record.EntryHash()
	if err != nil {
		return nil, err
	}
	if hex.EncodeToString(digest) == receipt.EntryHash {
		return digest, nil
	}
	if receipt.EntryHashScheme != EntryHashSchemeCheckpointDigest {
		emptied, err := checkpoint.EntryStatement(statement)
		if err != nil {
			return nil, err
		}
		if sum := sha256.Sum256(emptied); hex.EncodeToString(sum[:]) == receipt.EntryHash {
			return sum[:], nil
		}
	}
	return nil, fmt.Errorf("entry hash does not bind signed checkpoint")
}

type inclusionProof struct {
	size, index int64
	path        [][]byte
}

type decodedReceipt struct {
	alg                  int64
	protected, signature []byte
	proofs               []inclusionProof
}

// decodeReceipt applies agent-action-capsule's VerifyCOSEReceipt profile, so
// both accept the same receipts
// (checkpoint-conformance-vectors/receipt-vectors.json): a tag-18 COSE_Sign1
// whose message, protected header and inclusion-proof blobs each meet the
// receipt encoding rule (strictReceiptItem), with a detached payload,
// protected vds 1 and alg EdDSA (-8) or Ed25519 (-19), crit naming only understood labels, and 1 to
// maxInclusionProofs inclusion proofs that all decode.
func decodeReceipt(raw []byte) (decodedReceipt, error) {
	return decodeReceiptAlg(raw, isEd25519Alg)
}

// algEd25519 is COSE -19, Ed25519 as RFC 9864 fully specifies it; EdDSA (-8)
// names the same signature. A receipt under either takes the same strict
// Ed25519 check.
const algEd25519 = -19

func isEd25519Alg(alg int64) bool {
	return alg == int64(cose.AlgorithmEdDSA) || alg == algEd25519
}

// decodeReceiptAlg is decodeReceipt with the caller's rule for the protected
// alg: counting takes the algorithms its configured service key signs with.
func decodeReceiptAlg(raw []byte, accepts func(int64) bool) (decodedReceipt, error) {
	value, err := strictReceiptItem(raw, true)
	if err != nil {
		return decodedReceipt{}, fmt.Errorf("decode COSE receipt: %w", err)
	}
	tag, isTag := value.(cbor.Tag)
	parts, isArray := tag.Content.([]any)
	if !isTag || tag.Number != 18 || !isArray || len(parts) != 4 {
		return decodedReceipt{}, fmt.Errorf("receipt is not a COSE_Sign1 message")
	}
	protectedBytes, isBytes := parts[0].([]byte)
	if !isBytes {
		return decodedReceipt{}, fmt.Errorf("receipt is not a COSE_Sign1 message")
	}
	// An attached payload binds nothing: the signature must cover the root
	// rebuilt from the proof. Detached is CBOR null; the decode mode refuses
	// undefined, the other item that decodes to nil.
	if parts[2] != nil {
		return decodedReceipt{}, fmt.Errorf("receipt payload is attached; a receipt's payload must be detached")
	}
	signature, isBytes := parts[3].([]byte)
	if !isBytes {
		return decodedReceipt{}, fmt.Errorf("receipt signature is not a byte string")
	}
	protected := map[any]any{}
	if len(protectedBytes) != 0 {
		value, err := strictReceiptItem(protectedBytes, false)
		if err != nil {
			return decodedReceipt{}, fmt.Errorf("decode receipt protected header: %w", err)
		}
		var isMap bool
		if protected, isMap = value.(map[any]any); !isMap {
			return decodedReceipt{}, fmt.Errorf("receipt protected header is not a map")
		}
	}
	if vds, _ := protected[uint64(headerVDS)].(uint64); vds != vdsRFC9162 {
		return decodedReceipt{}, fmt.Errorf("receipt protected header requires RFC9162 VDS")
	}
	alg, ok := protected[uint64(headerAlg)].(int64)
	if !ok {
		return decodedReceipt{}, fmt.Errorf("receipt alg is not accepted")
	}
	if !accepts(alg) {
		return decodedReceipt{}, fmt.Errorf("receipt alg %d is not accepted", alg)
	}
	if err := checkCritical(protected); err != nil {
		return decodedReceipt{}, err
	}
	unprotected, isMap := parts[1].(map[any]any)
	if !isMap {
		return decodedReceipt{}, fmt.Errorf("receipt unprotected header is not a map")
	}
	vdp, isMap := unprotected[uint64(headerVDP)].(map[any]any)
	if !isMap {
		return decodedReceipt{}, fmt.Errorf("receipt missing VDP")
	}
	blobs, isArray := vdp[vdpInclusion].([]any)
	if !isArray || len(blobs) == 0 {
		return decodedReceipt{}, fmt.Errorf("receipt missing inclusion proof")
	}
	if len(blobs) > maxInclusionProofs {
		return decodedReceipt{}, fmt.Errorf("receipt has more than %d inclusion proofs", maxInclusionProofs)
	}
	// Decode every proof before verifying any: a valid proof must not hide a
	// malformed later entry in this unauthenticated array.
	proofs := make([]inclusionProof, 0, len(blobs))
	for _, entry := range blobs {
		blob, isBytes := entry.([]byte)
		if !isBytes {
			return decodedReceipt{}, fmt.Errorf("receipt proof is not bytes")
		}
		proof, err := decodeInclusionProof(blob)
		if err != nil {
			return decodedReceipt{}, err
		}
		proofs = append(proofs, proof)
	}
	return decodedReceipt{alg: alg, protected: protectedBytes, signature: signature, proofs: proofs}, nil
}

// decodeInclusionProof decodes CBOR [tree_size, leaf_index, [audit_path...]]
// under the receipt encoding rule, as the message around it is decoded, with
// unsigned integers for the sizes and 32-byte strings for the path, refusing
// a proof that cannot fit its tree so that it refuses the whole receipt.
func decodeInclusionProof(blob []byte) (inclusionProof, error) {
	value, err := strictReceiptItem(blob, false)
	if err != nil {
		return inclusionProof{}, fmt.Errorf("invalid inclusion proof: %w", err)
	}
	parts, isArray := value.([]any)
	if !isArray || len(parts) != 3 {
		return inclusionProof{}, fmt.Errorf("inclusion proof must be [tree_size, leaf_index, [path]]")
	}
	size, sizeOK := parts[0].(uint64)
	index, indexOK := parts[1].(uint64)
	if !sizeOK || !indexOK {
		return inclusionProof{}, fmt.Errorf("inclusion proof tree_size and leaf_index must be unsigned integers")
	}
	nodes, isArray := parts[2].([]any)
	if !isArray || len(nodes) > maxAuditPath {
		return inclusionProof{}, fmt.Errorf("inclusion proof path must be an array of at most %d nodes", maxAuditPath)
	}
	path := make([][]byte, len(nodes))
	for i, node := range nodes {
		raw, isBytes := node.([]byte)
		if !isBytes || len(raw) != sha256.Size {
			return inclusionProof{}, fmt.Errorf("inclusion proof path node must be a 32-byte string")
		}
		path[i] = raw
	}
	if index >= size || size > uint64(maxTreeSize) || int64(len(path)) != expectedPath(int64(size), int64(index)) {
		return inclusionProof{}, fmt.Errorf("invalid inclusion proof position or path length")
	}
	return inclusionProof{int64(size), int64(index), path}, nil
}

// strictReceiptItem decodes one CBOR item under the receipt encoding rule of
// agent-action-capsule's interop profile v1 section 6.2.2: no trailing bytes,
// definite lengths, shortest arguments, no repeated key, integer or text keys,
// valid UTF-8, no float, no simple value but false, true and null, no tag but
// an outer 18 when topTag, and at most maxReceiptDepth levels. Map order is
// not checked, so a validly signed header whose keys are not in canonical
// order is accepted.
func strictReceiptItem(data []byte, topTag bool) (any, error) {
	var value any
	if err := receiptDecoding.Unmarshal(data, &value); err != nil {
		return nil, err
	}
	// Shortest arguments: the deterministic re-encoding is as long as the
	// input, whatever the map order.
	if canonical, err := deterministicEncoding.Marshal(value); err != nil || len(canonical) != len(data) {
		return nil, fmt.Errorf("non-deterministic CBOR encoding")
	}
	var walk func(v any, depth int) error
	walk = func(v any, depth int) error {
		if depth > maxReceiptDepth {
			return fmt.Errorf("CBOR nested more than %d levels deep", maxReceiptDepth)
		}
		switch v := v.(type) {
		case nil, bool, uint64, int64, []byte, string:
			return nil
		case cbor.Tag:
			if depth != 0 || !topTag || v.Number != 18 {
				return fmt.Errorf("CBOR tag %d is not the outer tag 18", v.Number)
			}
			return walk(v.Content, depth+1)
		case []any:
			for _, item := range v {
				if err := walk(item, depth+1); err != nil {
					return err
				}
			}
			return nil
		case map[any]any:
			for key, item := range v {
				switch key.(type) {
				case uint64, int64, string:
				default:
					return fmt.Errorf("CBOR map key is not an integer or text")
				}
				if err := walk(item, depth+1); err != nil {
					return err
				}
			}
			return nil
		}
		// A float, an integer below -2^63 or a simple value but false, true
		// and null.
		return fmt.Errorf("CBOR item of type %T is not allowed", v)
	}
	if err := walk(value, 0); err != nil {
		return nil, err
	}
	return value, nil
}

// checkCritical enforces RFC 9052 section 3.1: crit is a non-empty array of
// labels that are present in the protected header and understood here.
func checkCritical(protected map[any]any) error {
	raw, present := protected[uint64(headerCrit)]
	if !present {
		return nil
	}
	labels, isArray := raw.([]any)
	if !isArray || len(labels) == 0 {
		return fmt.Errorf("receipt crit must be a non-empty array")
	}
	for _, label := range labels {
		switch label.(type) {
		case uint64, int64, string:
		default:
			return fmt.Errorf("receipt crit lists a label that is not an integer or text")
		}
		if _, listed := protected[label]; !listed {
			return fmt.Errorf("receipt crit lists a header absent from the protected header")
		}
		if value, isUint := label.(uint64); !isUint || !understoodLabels[value] {
			return fmt.Errorf("receipt crit marks a header this verifier does not understand")
		}
	}
	return nil
}

func sigStructure(protected, root []byte) []byte {
	encoded, err := deterministicEncoding.Marshal([]any{"Signature1", protected, []byte{}, root})
	if err != nil {
		panic(err) // a fixed shape of text and byte strings always encodes
	}
	return encoded
}

func rootFromProof(entry []byte, index, size int64, path [][]byte) ([]byte, bool) {
	if index < 0 || index >= size || size > maxTreeSize || int64(len(path)) != expectedPath(size, index) {
		return nil, false
	}
	leaf := sha256.Sum256(append([]byte{0}, entry...))
	siblings := append([][]byte(nil), path...)
	var fold func(int64, int64) ([]byte, bool)
	fold = func(n, m int64) ([]byte, bool) {
		if n == 1 {
			return leaf[:], true
		}
		if len(siblings) == 0 {
			return nil, false
		}
		k := largestPowerBelow(n)
		sibling := siblings[len(siblings)-1]
		siblings = siblings[:len(siblings)-1]
		if m < k {
			child, ok := fold(k, m)
			if !ok {
				return nil, false
			}
			return nodeHash(child, sibling), true
		}
		child, ok := fold(n-k, m-k)
		if !ok {
			return nil, false
		}
		return nodeHash(sibling, child), true
	}
	root, ok := fold(size, index)
	return root, ok && len(siblings) == 0
}
func nodeHash(left, right []byte) []byte {
	input := make([]byte, 1, 1+len(left)+len(right))
	input[0] = 1
	input = append(input, left...)
	input = append(input, right...)
	sum := sha256.Sum256(input)
	return sum[:]
}
func largestPowerBelow(n int64) int64 {
	if n <= 1 {
		return 1
	}
	k := int64(1)
	for k <= (n-1)/2 {
		k *= 2
	}
	return k
}
func expectedPath(size, index int64) int64 {
	var count int64
	for size > 1 {
		k := largestPowerBelow(size)
		if index < k {
			size = k
		} else {
			size -= k
			index -= k
		}
		count++
	}
	return count
}
