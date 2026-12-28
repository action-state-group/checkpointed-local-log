package checkpoint

// Support for the checkpoint wire form of draft-mih-scitt-checkpointed-local-log-04,
// "Checking a Checkpoint". VerifyWire02 verifies it against a trusted key;
// this package emits it and ParseRecord reads it, and the -01 form too.

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"unicode/utf8"

	"github.com/action-state-group/checkpointed-local-log/go/mmr"
	dtmmr "github.com/datatrails/go-datatrails-merklelog/mmr"
	"github.com/fxamacker/cbor/v2"
)

// Wire02 is a checkpoint that passed the checkpoint checks.
type Wire02 struct {
	Issuer, Subject            string
	LogSize, PrevSize          uint64
	Commitment, PrevCommitment []byte
	// Claims is the signed payload, so a claim keeps its CBOR type
	// ("cadence" in particular).
	Claims map[any]any
	// Digest is SHA-256 of the Sig_structure.
	Digest [sha256.Size]byte
}

// wire02Decoding decodes a checkpoint's CBOR: no repeated key, no indefinite
// length, no tag, bounded nesting and size.
var wire02Decoding = func() cbor.DecMode {
	mode, err := cbor.DecOptions{
		DupMapKey:   cbor.DupMapKeyEnforcedAPF,
		IndefLength: cbor.IndefLengthForbidden,
		TagsMd:      cbor.TagsForbidden,
		BignumTag:   cbor.BignumTagForbidden,
		// wire02Check applies the limits; these only have to be no stricter.
		MaxNestedLevels:  32,
		MaxArrayElements: wire02MaxItems,
		MaxMapPairs:      wire02MaxItems,
	}.DecMode()
	if err != nil {
		panic(err)
	}
	return mode
}()

const (
	wire02TagSign1  = 0xd2
	wire02MaxBytes  = 1 << 20
	wire02SizeBound = 1 << 50 // MMR sizes are below this in every library
)

// ErrClaimsOutOfOrder is VerifyWire02's error for a checkpoint whose only fault
// is the key order of its claims.
var ErrClaimsOutOfOrder = errors.New("claims out of order")

// VerifyWire02 checks statement against producer, the raw public key the
// caller already trusts for the log: an Ed25519 (COSE -19 or -8), ML-DSA-65
// (-49) or ML-DSA-87 (-50) key, told apart by its length (see RawTrustedKey).
// It applies the default profile: a log hashed with SHA-256.
func VerifyWire02(statement, producer []byte) (Wire02, error) {
	return VerifyWire02WithProfile(statement, producer, ProfileDefault)
}

// VerifyWire02WithProfile is VerifyWire02 under profile. ProfileCNSA2 takes
// ML-DSA-87 only, a SHA-384 key id, and a log hashed with SHA-384: 48 bytes
// per commitment peak and consistency proof node.
func VerifyWire02WithProfile(statement, producer []byte, profile SignatureProfile) (Wire02, error) {
	var out Wire02
	if profile != ProfileDefault && profile != ProfileCNSA2 {
		return out, fmt.Errorf("unknown signature profile %d", profile)
	}
	key, err := RawTrustedKey(producer)
	if err != nil {
		return out, fmt.Errorf("producer key: %w", err)
	}
	if len(statement) == 0 || len(statement) > wire02MaxBytes || statement[0] != wire02TagSign1 {
		return out, fmt.Errorf("checkpoint is not a tagged COSE_Sign1 within the size limit")
	}
	// The unprotected header is not signed and is judged as the -01 form's is
	// (checkUnprotectedHeader, as an unknown claim's value is read, in any key
	// order); the rest of the statement is checked with its header empty.
	statement, err = withEmptyUnprotected(statement)
	if err != nil {
		return out, fmt.Errorf("decode checkpoint: %w", err)
	}
	if err := wire02Check(statement, true); err != nil {
		return out, fmt.Errorf("decode checkpoint: %w", err)
	}
	var parts []any
	if err := wire02Decoding.Unmarshal(statement[1:], &parts); err != nil {
		return out, fmt.Errorf("decode checkpoint: %w", err)
	}
	if err := wire02Keys(parts); err != nil {
		return out, err
	}
	if len(parts) != 4 {
		return out, fmt.Errorf("checkpoint is not a COSE_Sign1")
	}
	protected, protectedOK := parts[0].([]byte)
	_, unprotectedOK := parts[1].(map[any]any)
	payload, payloadOK := parts[2].([]byte)
	signature, signatureOK := parts[3].([]byte)
	if !protectedOK || !unprotectedOK || !payloadOK || !signatureOK {
		return out, fmt.Errorf("checkpoint is not a COSE_Sign1 with an attached payload")
	}
	headers, err := wire02Map(protected, "protected header")
	if err != nil {
		return out, err
	}
	alg, ok := headers[uint64(1)].(int64)
	if !ok || !acceptedAlg(alg, profile) || !keyFitsAlg(key, alg) {
		return out, fmt.Errorf("checkpoint alg does not fit the trusted producer key")
	}
	if err := wire02Critical(headers); err != nil {
		return out, err
	}
	wantKID, err := KeyID(key, profile)
	if err != nil {
		return out, err
	}
	if kid, ok := headers[uint64(4)].([]byte); !ok || !bytes.Equal(kid, wantKID) {
		return out, fmt.Errorf("checkpoint kid is not the trusted producer key")
	}
	sigStructure, err := canonicalCBOR.Marshal([]any{"Signature1", protected, []byte{}, payload})
	if err != nil {
		return out, err
	}
	if len(signature) != SignatureLength(alg) || !verifyAlg(alg, key.Pub, sigStructure, signature) {
		return out, fmt.Errorf("checkpoint signature does not verify")
	}
	cwt, ok := headers[uint64(15)].(map[any]any)
	if !ok {
		return out, fmt.Errorf("checkpoint CWT claims are missing")
	}
	issuer, issuerOK := cwt[uint64(1)].(string)
	subject, subjectOK := cwt[uint64(2)].(string)
	if !issuerOK || !subjectOK || issuer == "" || subject == "" {
		return out, fmt.Errorf("checkpoint CWT claims lack a non-empty text iss and sub")
	}
	known, opaque, err := wire02KnownClaims(payload)
	if err != nil {
		return out, err
	}
	claims, err := wire02Map(known, "payload")
	if err != nil {
		return out, err
	}
	for name := range claims {
		if _, ok := name.(string); !ok {
			return out, fmt.Errorf("checkpoint payload claim name is not text")
		}
	}
	// An unknown claim holding a tag or a simple value is kept as its encoded
	// item: it is signed, and its tag is not interpreted.
	for name, value := range opaque {
		claims[name] = cbor.RawMessage(value)
	}
	out = Wire02{Issuer: issuer, Subject: subject, Claims: claims, Digest: sha256.Sum256(sigStructure)}
	if err := checkWire02Claims(&out, profile.Hash()); err != nil {
		return Wire02{}, err
	}
	// Last, so that the error means key order is the only fault.
	if _, err := claimEntries(payload, true); err != nil {
		if _, other := claimEntries(payload, false); other != nil {
			return Wire02{}, fmt.Errorf("checkpoint claims are not deterministically encoded: %w", other)
		}
		return Wire02{}, ErrClaimsOutOfOrder
	}
	return out, nil
}

func wire02Map(data []byte, name string) (map[any]any, error) {
	if err := wire02Check(data, false); err != nil {
		return nil, fmt.Errorf("decode checkpoint %s: %w", name, err)
	}
	var value any
	if err := wire02Decoding.Unmarshal(data, &value); err != nil {
		return nil, fmt.Errorf("decode checkpoint %s: %w", name, err)
	}
	m, ok := value.(map[any]any)
	if !ok {
		return nil, fmt.Errorf("checkpoint %s is not a map", name)
	}
	return m, wire02Keys(m)
}

// wire02Keys refuses a map key that is not an integer or text, at any depth,
// as the other libraries do.
func wire02Keys(item any) error {
	switch v := item.(type) {
	case []any:
		for _, child := range v {
			if err := wire02Keys(child); err != nil {
				return err
			}
		}
	case map[any]any:
		for key, child := range v {
			switch key.(type) {
			case uint64, int64, string:
			default:
				return fmt.Errorf("checkpoint map key is not an integer or text")
			}
			if err := wire02Keys(child); err != nil {
				return err
			}
		}
	}
	return nil
}

func wire02Critical(headers map[any]any) error {
	raw, present := headers[uint64(2)]
	if !present {
		return nil
	}
	labels, ok := raw.([]any)
	if !ok || len(labels) == 0 {
		return fmt.Errorf("checkpoint crit must be a non-empty array")
	}
	for _, label := range labels {
		value, ok := label.(uint64)
		if !ok || (value != 1 && value != 3 && value != 4 && value != 15) {
			return fmt.Errorf("checkpoint crit names a header this verifier does not understand")
		}
		if _, listed := headers[value]; !listed {
			return fmt.Errorf("checkpoint crit lists an absent header")
		}
	}
	return nil
}

func checkWire02Claims(cp *Wire02, h mmr.Hash) error {
	claims := cp.Claims
	if kind, _ := claims["kind"].(string); kind != wireKind {
		return fmt.Errorf("checkpoint kind is invalid")
	}
	var ok bool
	if cp.LogSize, ok = claims["log_size"].(uint64); !ok {
		return fmt.Errorf("checkpoint log_size is not an unsigned integer")
	}
	if cp.PrevSize, ok = claims["prev_size"].(uint64); !ok {
		return fmt.Errorf("checkpoint prev_size is not an unsigned integer")
	}
	if cp.Commitment, ok = claims["commitment"].([]byte); !ok {
		return fmt.Errorf("checkpoint commitment is not a byte string")
	}
	if cp.PrevCommitment, ok = claims["prev_commitment"].([]byte); !ok {
		return fmt.Errorf("checkpoint prev_commitment is not a byte string")
	}
	issuedAt, ok := claims["issued_at"].(string)
	if !ok {
		return fmt.Errorf("checkpoint issued_at is not text")
	}
	if _, ok := parseIssuedAt(issuedAt); !ok {
		return fmt.Errorf("checkpoint issued_at is not an RFC 3339 date-time")
	}
	if cp.LogSize >= wire02SizeBound || cp.PrevSize >= wire02SizeBound {
		return fmt.Errorf("checkpoint size is too large")
	}
	newPeaks, err := splitPeaks(cp.Commitment, h.Size())
	if err != nil {
		return err
	}
	prevPeaks, err := splitPeaks(cp.PrevCommitment, h.Size())
	if err != nil {
		return err
	}
	if err := checkSizesAndPeaks(cp.LogSize, cp.PrevSize, newPeaks, prevPeaks); err != nil {
		return err
	}
	if raw, present := claims["leaf_count"]; present {
		count, ok := raw.(uint64)
		leaves, _ := mmr.LeafCount(cp.LogSize)
		if !ok || count != leaves {
			return fmt.Errorf("checkpoint leaf_count is invalid")
		}
	}
	proof, hasProof := claims["consistency_proof"]
	if cp.PrevSize == 0 || cp.PrevSize == cp.LogSize {
		if hasProof {
			return fmt.Errorf("checkpoint consistency_proof must be absent")
		}
		if cp.PrevSize == cp.LogSize && !bytes.Equal(cp.Commitment, cp.PrevCommitment) {
			return fmt.Errorf("checkpoint commitment changed without growth")
		}
		return nil
	}
	if !hasProof {
		return fmt.Errorf("checkpoint consistency_proof is missing")
	}
	return checkWire02Consistency(h, proof, cp.PrevSize, cp.LogSize, prevPeaks, newPeaks)
}

func splitPeaks(commitment []byte, width int) ([][]byte, error) {
	if len(commitment)%width != 0 {
		return nil, fmt.Errorf("checkpoint commitment length is invalid")
	}
	peaks := make([][]byte, 0, len(commitment)/width)
	for i := 0; i < len(commitment); i += width {
		peaks = append(peaks, commitment[i:i+width])
	}
	return peaks, nil
}

// parseWire02Proof reads the MMR profile's consistency proof,
// [tree-size-1, tree-size-2, consistency-paths, right-peaks], whose nodes are
// width bytes: the paths (one per old peak) and the right peaks.
func parseWire02Proof(data []byte, prevSize, logSize uint64, width int) ([][][]byte, [][]byte, error) {
	var content []any
	if err := wire02Check(data, false); err != nil {
		return nil, nil, fmt.Errorf("decode consistency proof: %w", err)
	}
	if err := wire02Decoding.Unmarshal(data, &content); err != nil || len(content) != 4 {
		return nil, nil, fmt.Errorf("checkpoint consistency_proof shape is invalid")
	}
	size1, ok1 := content[0].(uint64)
	size2, ok2 := content[1].(uint64)
	if !ok1 || !ok2 || size1 != prevSize || size2 != logSize {
		return nil, nil, fmt.Errorf("checkpoint consistency_proof sizes are invalid")
	}
	paths, ok := content[2].([]any)
	if !ok {
		return nil, nil, fmt.Errorf("checkpoint consistency_proof paths are not an array")
	}
	witness := make([][][]byte, len(paths))
	for i, path := range paths {
		nodes, err := wire02Nodes(path, width)
		if err != nil {
			return nil, nil, err
		}
		witness[i] = nodes
	}
	right, err := wire02Nodes(content[3], width)
	if err != nil {
		return nil, nil, err
	}
	return witness, right, nil
}

// wire02Covered is the number of new peaks that hold at least one old peak:
// the paths reach exactly these, so the right peaks are the new peaks after
// them. prevSize and logSize are complete MMR sizes with 0 < prevSize < logSize.
func wire02Covered(prevSize, logSize uint64) int {
	if prevSize == 0 || logSize == 0 {
		return 0
	}
	newPositions := dtmmr.Peaks(logSize - 1)
	covered := map[int]bool{}
	for _, old := range dtmmr.Peaks(prevSize - 1) {
		for i, position := range newPositions {
			if position >= old {
				covered[i] = true
				break
			}
		}
	}
	return len(covered)
}

// checkRightPeaks requires right to be the new peaks no path reaches: the tail
// of the new accumulator after the covered ones.
func checkRightPeaks(right, newPeaks [][]byte, prevSize, logSize uint64) error {
	if len(right) != len(newPeaks)-wire02Covered(prevSize, logSize) || !equalPeaks(right, newPeaks[len(newPeaks)-len(right):]) {
		return fmt.Errorf("checkpoint consistency_proof right-peaks are invalid")
	}
	return nil
}

// checkWire02Consistency verifies the MMR profile's consistency proof,
// [tree-size-1, tree-size-2, consistency-paths, right-peaks].
func checkWire02Consistency(h mmr.Hash, raw any, prevSize, logSize uint64, prevPeaks, newPeaks [][]byte) error {
	data, ok := raw.([]byte)
	if !ok {
		return fmt.Errorf("checkpoint consistency_proof is not a byte string")
	}
	witness, right, err := parseWire02Proof(data, prevSize, logSize, h.Size())
	if err != nil {
		return err
	}
	if err := checkRightPeaks(right, newPeaks, prevSize, logSize); err != nil {
		return err
	}
	proof := mmr.ConsistencyProof{
		V: 1, Kind: "consistency", OldSize: prevSize, NewSize: logSize,
		OldPeaks: prevPeaks, Witness: witness, NewPeaks: newPeaks,
	}
	if !mmr.VerifyConsistencyWith(h, mmr.RootFromPeaksWith(h, prevPeaks), mmr.RootFromPeaksWith(h, newPeaks), proof) {
		return fmt.Errorf("checkpoint consistency proof is invalid")
	}
	return nil
}

func wire02Nodes(value any, width int) ([][]byte, error) {
	items, ok := value.([]any)
	if !ok {
		return nil, fmt.Errorf("checkpoint consistency_proof path is not an array")
	}
	nodes := make([][]byte, len(items))
	for i, item := range items {
		node, ok := item.([]byte)
		if !ok || len(node) != width {
			return nil, fmt.Errorf("checkpoint consistency_proof node is not %d bytes", width)
		}
		nodes[i] = node
	}
	return nodes, nil
}

// wire02ClaimSet is the claims the reader treats as known; the value of any
// other top-level claim may hold tags and simple values.
var wire02ClaimSet = map[string]bool{
	"kind": true, "log_size": true, "commitment": true, "prev_size": true, "prev_commitment": true,
	"issued_at": true, "consistency_proof": true, "leaf_count": true, "cadence": true,
}

// wire02KnownClaims checks each unknown claim of the payload map with its
// value read in opaque mode (any tag, content one level deeper and not
// interpreted, and any simple value from the second byte up) and every other
// encoding rule kept. It returns the payload map without the unknown claims
// whose value holds a tag or a simple value, which keep the rules of
// wire02Check no longer; those are returned by name as their encoded items.
// A payload that is not a well-formed map is returned as it is, for wire02Map
// to refuse.
func wire02KnownClaims(payload []byte) ([]byte, map[any][]byte, error) {
	head := strictReader{data: payload}
	major, count, err := head.head()
	if err != nil || major != 5 || count > wire02MaxItems {
		return payload, nil, nil
	}
	rest := head.data
	left := wire02MaxItems - count
	var kept []byte
	n := uint64(0)
	opaque := map[any][]byte{}
	seen := map[string]bool{}
	for range count {
		keyStart := rest
		if len(rest) == 0 || rest[0]>>5 > 3 || rest[0]>>5 == 2 {
			return payload, nil, nil
		}
		if rest, err = wire02Item(rest, 1, false, false, &left); err != nil {
			return payload, nil, nil
		}
		key := keyStart[:len(keyStart)-len(rest)]
		if seen[string(key)] {
			return payload, nil, nil
		}
		seen[string(key)] = true
		name, unknown := "", false
		if key[0]>>5 == 3 {
			if err := wire02Decoding.Unmarshal(key, &name); err != nil {
				return payload, nil, nil
			}
			unknown = !wire02ClaimSet[name]
		}
		valueStart := rest
		if rest, err = wire02Item(rest, 1, false, unknown, &left); err != nil {
			if unknown {
				return nil, nil, fmt.Errorf("decode checkpoint payload: %w", err)
			}
			return payload, nil, nil
		}
		value := valueStart[:len(valueStart)-len(rest)]
		if unknown {
			if err := wire02OpaqueKeys(value); err != nil {
				return nil, nil, fmt.Errorf("decode checkpoint payload: %w", err)
			}
			// A value the strict decoder reads keeps its decoded form in Claims.
			var plain any
			if wire02Check(value, false) != nil || wire02Decoding.Unmarshal(value, &plain) != nil {
				opaque[name] = value
				continue
			}
		}
		kept = append(append(kept, key...), value...)
		n++
	}
	if len(rest) != 0 {
		return payload, nil, nil
	}
	return append(mapHead(n), kept...), opaque, nil
}

// mapHead is the shortest head of a map of n entries, n at most wire02MaxItems.
func mapHead(n uint64) []byte {
	switch {
	case n < 24:
		return []byte{0xa0 | byte(n)}
	case n < 1<<8:
		return []byte{0xb8, byte(n)}
	}
	return []byte{0xb9, byte(n >> 8), byte(n)}
}

// wire02OpaqueKeys checks the map keys inside one item wire02Item has passed:
// each is an integer or text (no tag, not even a self-describing one), and
// none is repeated within its map. It never decodes a tag.
func wire02OpaqueKeys(data []byte) error {
	_, err := wire02WalkKeys(data)
	return err
}

func wire02WalkKeys(data []byte) ([]byte, error) {
	major, info := data[0]>>5, data[0]&31
	head := 1
	arg := uint64(info)
	if info >= 24 {
		width := 1 << (info - 24)
		head += width
		arg = 0
		for _, b := range data[1:head] {
			arg = arg<<8 | uint64(b)
		}
	}
	rest := data[head:]
	var err error
	switch major {
	case 2:
		return rest[arg:], nil
	case 3:
		if !utf8.Valid(rest[:arg]) {
			return nil, fmt.Errorf("CBOR text is not UTF-8")
		}
		return rest[arg:], nil
	case 4:
		for range arg {
			if rest, err = wire02WalkKeys(rest); err != nil {
				return nil, err
			}
		}
	case 5:
		seen := map[string]bool{}
		for range arg {
			if m := rest[0] >> 5; m != 0 && m != 1 && m != 3 {
				return nil, fmt.Errorf("checkpoint map key is not an integer or text")
			}
			keyStart := rest
			if rest, err = wire02WalkKeys(rest); err != nil {
				return nil, err
			}
			key := string(keyStart[:len(keyStart)-len(rest)])
			if seen[key] {
				return nil, fmt.Errorf("checkpoint map key is repeated")
			}
			seen[key] = true
			if rest, err = wire02WalkKeys(rest); err != nil {
				return nil, err
			}
		}
	case 6:
		return wire02WalkKeys(rest)
	case 7:
		if info == 24 {
			return rest, nil
		}
		if info >= 25 && info <= 27 {
			return rest, nil
		}
	}
	return rest, nil
}
