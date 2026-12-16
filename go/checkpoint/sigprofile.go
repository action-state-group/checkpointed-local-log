package checkpoint

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/sha512"
	"errors"
	"fmt"
	"math"
	"math/bits"

	"github.com/action-state-group/checkpointed-local-log/go/internal/ed25519strict"
	"github.com/action-state-group/checkpointed-local-log/go/mmr"
	"github.com/fxamacker/cbor/v2"
)

// This file is the checkpoint signature profile of -03 ("Signature Algorithms
// and Key Identifiers"): which COSE algorithms a verifier accepts, which key
// each needs, the key identifier each key has, and the signature length each
// algorithm fixes. It checks a COSE_Sign1 against a key the verifier already
// trusts. Of the claims it reads only the sizes and commitments, for the
// commitment length each profile's log hash fixes (CheckCommitmentLengths).
// The vectors in cll-03-signature-vectors/ pin every rule.

// COSE algorithm identifiers of the -03 verify set (IANA COSE Algorithms).
const (
	AlgEdDSA   int64 = -8  // EdDSA (RFC 9053), with an OKP Ed25519 key
	AlgEd25519 int64 = -19 // Ed25519, fully specified (RFC 9864)
	AlgMLDSA65 int64 = -49 // ML-DSA-65 (RFC 9964)
	AlgMLDSA87 int64 = -50 // ML-DSA-87 (RFC 9964)
)

// COSE key types and the OKP curve the verify set uses.
const (
	KeyTypeOKP   int64 = 1 // RFC 9053
	KeyTypeAKP   int64 = 7 // RFC 9964
	CurveEd25519 int64 = 6
)

// SignatureProfile selects the algorithms a verifier accepts, the hash of an
// AKP key identifier, and the log's hash (its node value size).
type SignatureProfile int

const (
	// ProfileDefault accepts -19, -8, -49 and -50; AKP kids use SHA-256.
	ProfileDefault SignatureProfile = iota
	// ProfileCNSA2 accepts -50 only; AKP kids use SHA-384; the log is
	// MMR_SHA384.
	ProfileCNSA2
)

// TrustedKey is the public key a verifier trusts for a log's signing
// identity: an OKP Ed25519 key (Crv set, Alg zero) or an AKP key (Alg set).
type TrustedKey struct {
	Kty int64
	Alg int64
	Crv int64
	Pub []byte
}

// ML-DSA public key lengths (RFC 9964 Table 1).
const (
	mldsa65PublicKeySize = 1952
	mldsa87PublicKeySize = 2592
)

// RawTrustedKey is the TrustedKey for a raw public key, whose length gives its
// algorithm: 32 bytes is Ed25519, 1952 ML-DSA-65 and 2592 ML-DSA-87.
func RawTrustedKey(public []byte) (TrustedKey, error) {
	pub := append([]byte(nil), public...)
	switch len(public) {
	case ed25519.PublicKeySize:
		return TrustedKey{Kty: KeyTypeOKP, Crv: CurveEd25519, Pub: pub}, nil
	case mldsa65PublicKeySize:
		return TrustedKey{Kty: KeyTypeAKP, Alg: AlgMLDSA65, Pub: pub}, nil
	case mldsa87PublicKeySize:
		return TrustedKey{Kty: KeyTypeAKP, Alg: AlgMLDSA87, Pub: pub}, nil
	}
	return TrustedKey{}, fmt.Errorf("public key of %d bytes is not an Ed25519, ML-DSA-65 or ML-DSA-87 key", len(public))
}

// Accepts reports whether alg is a signature algorithm this key signs with
// under the default profile.
func (k TrustedKey) Accepts(alg int64) bool {
	return acceptedAlg(alg, ProfileDefault) && keyFitsAlg(k, alg)
}

// Verify checks signature over message under alg, which the key must Accept.
// Ed25519 is verified strictly; ML-DSA with the empty context.
func (k TrustedKey) Verify(alg int64, message, signature []byte) bool {
	return k.Accepts(alg) && len(signature) == SignatureLength(alg) && verifyAlg(alg, k.Pub, message, signature)
}

// SignatureError names the rule a checkpoint signature broke. Code is one of
// cose-malformed, alg-not-accepted, alg-key-mismatch, kid-mismatch,
// signature-length, signature-invalid, and, from CheckCommitmentLengths,
// payload-malformed and commitment-length.
type SignatureError struct {
	Code string
	// Detail says more, such as the log hash a width refusal was against.
	Detail string
}

func (e *SignatureError) Error() string {
	if e.Detail != "" {
		return "checkpoint signature: " + e.Code + ": " + e.Detail
	}
	return "checkpoint signature: " + e.Code
}

func sigErr(code string) error { return &SignatureError{Code: code} }

// SignatureLength is the signature length alg fixes: RFC 8032 for Ed25519 and
// RFC 9964 Table 1 for ML-DSA. It is 0 for an algorithm outside the verify set.
func SignatureLength(alg int64) int {
	switch alg {
	case AlgEdDSA, AlgEd25519:
		return ed25519.SignatureSize
	case AlgMLDSA65:
		return 3309
	case AlgMLDSA87:
		return 4627
	}
	return 0
}

// KeyID is the key identifier -03 assigns to key under profile: the raw
// public key for OKP, and for AKP the COSE Key Thumbprint (RFC 9679) over
// {1: 7, 3: alg, -1: pub} (RFC 9964 Section 6), with SHA-256, or SHA-384
// under ProfileCNSA2.
func KeyID(key TrustedKey, profile SignatureProfile) ([]byte, error) {
	switch key.Kty {
	case KeyTypeOKP:
		return append([]byte(nil), key.Pub...), nil
	case KeyTypeAKP:
		encoded, err := canonicalCBOR.Marshal(map[int64]any{1: KeyTypeAKP, 3: key.Alg, -1: key.Pub})
		if err != nil {
			return nil, err
		}
		if profile == ProfileCNSA2 {
			sum := sha512.Sum384(encoded)
			return sum[:], nil
		}
		sum := sha256.Sum256(encoded)
		return sum[:], nil
	}
	return nil, fmt.Errorf("key type %d has no -03 key identifier", key.Kty)
}

type sign1 struct {
	_           struct{} `cbor:",toarray"`
	Protected   []byte
	Unprotected map[any]any
	Payload     []byte
	Signature   []byte
}

type sigStructure struct {
	_           struct{} `cbor:",toarray"`
	Context     string
	Protected   []byte
	ExternalAAD []byte
	Payload     []byte
}

var strictDecode = func() cbor.DecMode {
	mode, err := cbor.DecOptions{DupMapKey: cbor.DupMapKeyEnforcedAPF, IndefLength: cbor.IndefLengthForbidden}.DecMode()
	if err != nil {
		panic(err)
	}
	return mode
}()

// claimsDecode reads the claims of check 4 with exact field names: the
// default decoder would also match "COMMITMENT" to `commitment`.
var claimsDecode = func() cbor.DecMode {
	mode, err := cbor.DecOptions{DupMapKey: cbor.DupMapKeyEnforcedAPF, IndefLength: cbor.IndefLengthForbidden, FieldNameMatching: cbor.FieldNameMatchingCaseSensitive}.DecMode()
	if err != nil {
		panic(err)
	}
	return mode
}()

// VerifySignatureProfile checks a checkpoint COSE_Sign1 against key under
// profile, in the order -03 gives: the algorithm is accepted, the key fits the
// algorithm, the kid is the key's identifier, the signature has the
// algorithm's length, and the signature verifies (ML-DSA with the empty
// context). It returns the payload, or a *SignatureError.
func VerifySignatureProfile(statement []byte, key TrustedKey, profile SignatureProfile) ([]byte, error) {
	if len(statement) == 0 || len(statement) > MaxEncodedBytes {
		return nil, sigErr("cose-malformed")
	}
	// The unprotected header is not signed and is checked as sent; the decoders
	// below see it empty (see withEmptyUnprotected).
	statement, err := withEmptyUnprotected(statement)
	if err != nil {
		return nil, sigErr("cose-malformed")
	}
	var tag cbor.RawTag
	if err := strictDecode.Unmarshal(statement, &tag); err != nil || tag.Number != 18 {
		return nil, sigErr("cose-malformed")
	}
	var message sign1
	if err := strictDecode.Unmarshal(tag.Content, &message); err != nil || message.Protected == nil || message.Payload == nil || message.Signature == nil {
		return nil, sigErr("cose-malformed")
	}
	// The signature covers the header bytes as sent, so their map order is not
	// judged: shipped signers write more than one.
	if err := checkStrictCBOR(message.Protected, false); err != nil {
		return nil, sigErr("cose-malformed")
	}
	header, err := integerLabels(message.Protected)
	if err != nil || !criticalLabelsUnderstood(header) {
		return nil, sigErr("cose-malformed")
	}
	alg, ok := header[1].(int64)
	if !ok || !acceptedAlg(alg, profile) {
		return nil, sigErr("alg-not-accepted")
	}
	if !keyFitsAlg(key, alg) {
		return nil, sigErr("alg-key-mismatch")
	}
	want, err := KeyID(key, profile)
	if err != nil {
		return nil, sigErr("alg-key-mismatch")
	}
	if kid, ok := header[4].([]byte); !ok || !bytes.Equal(kid, want) {
		return nil, sigErr("kid-mismatch")
	}
	if len(message.Signature) != SignatureLength(alg) {
		return nil, sigErr("signature-length")
	}
	toBeSigned, err := canonicalCBOR.Marshal(sigStructure{Context: "Signature1", Protected: message.Protected, ExternalAAD: []byte{}, Payload: message.Payload})
	if err != nil {
		return nil, err
	}
	if !verifyAlg(alg, key.Pub, toBeSigned, message.Signature) {
		return nil, sigErr("signature-invalid")
	}
	return message.Payload, nil
}

// integerLabels returns the entries of a protected header that have an integer
// label, the only ones this verifier reads. A text label is ignored.
func integerLabels(protected []byte) (map[int64]any, error) {
	var labels map[any]any
	if err := strictDecode.Unmarshal(protected, &labels); err != nil {
		return nil, err
	}
	header := make(map[int64]any, len(labels))
	for label, value := range labels {
		switch l := label.(type) {
		case uint64:
			if l <= math.MaxInt64 {
				header[int64(l)] = value
			}
		case int64:
			header[l] = value
		}
	}
	return header, nil
}

// criticalLabelsUnderstood is understandsCritical for a header decoded here,
// whose crit labels may decode as signed or unsigned integers.
func criticalLabelsUnderstood(header map[int64]any) bool {
	raw, present := header[2]
	if !present {
		return true
	}
	labels, ok := raw.([]any)
	if !ok || len(labels) == 0 {
		return false
	}
	for _, label := range labels {
		var value int64
		switch l := label.(type) {
		case uint64:
			value = int64(l)
		case int64:
			value = l
		default:
			return false
		}
		if _, listed := header[value]; !listed || !understoodLabel(value) {
			return false
		}
	}
	return true
}

func acceptedAlg(alg int64, profile SignatureProfile) bool {
	if profile == ProfileCNSA2 {
		return alg == AlgMLDSA87
	}
	return alg == AlgEd25519 || alg == AlgEdDSA || alg == AlgMLDSA65 || alg == AlgMLDSA87
}

func keyFitsAlg(key TrustedKey, alg int64) bool {
	switch alg {
	case AlgEd25519, AlgEdDSA:
		return key.Kty == KeyTypeOKP && key.Crv == CurveEd25519 && key.Alg == 0 && len(key.Pub) == ed25519.PublicKeySize
	case AlgMLDSA65, AlgMLDSA87:
		return key.Kty == KeyTypeAKP && key.Alg == alg && len(key.Pub) == akpPublicKeyLength(alg)
	}
	return false
}

// akpPublicKeyLength is the ML-DSA public key length (RFC 9964 Table 1).
func akpPublicKeyLength(alg int64) int {
	if alg == AlgMLDSA87 {
		return 2592
	}
	return 1952
}

func verifyAlg(alg int64, pub, message, signature []byte) bool {
	switch alg {
	case AlgEd25519, AlgEdDSA:
		return ed25519strict.Verify(pub, message, signature)
	case AlgMLDSA65, AlgMLDSA87:
		params := mldsa.MLDSA65()
		if alg == AlgMLDSA87 {
			params = mldsa.MLDSA87()
		}
		pk, err := mldsa.NewPublicKey(params, pub)
		if err != nil {
			return false
		}
		return mldsa.Verify(pk, message, signature, nil) == nil
	}
	return false
}

// IsSignatureError reports whether err is a *SignatureError with code.
func IsSignatureError(err error, code string) bool {
	var e *SignatureError
	return errors.As(err, &e) && e.Code == code
}

// Hash is the log hash the profile fixes: MMR_SHA384 under CNSA 2.0,
// MMR_SHA256 otherwise.
func (p SignatureProfile) Hash() mmr.Hash {
	if p == ProfileCNSA2 {
		return mmr.SHA384
	}
	return mmr.SHA256
}

// NodeSize is the node value size of the log hash profile fixes: 32 bytes
// (MMR_SHA256) by default, 48 (MMR_SHA384, the MMR profile with H = SHA-384)
// under CNSA 2.0.
func NodeSize(profile SignatureProfile) int {
	if profile == ProfileCNSA2 {
		return 48
	}
	return 32
}

// CheckNodeValues requires every peak of each accumulator to be
// NodeSize(profile) bytes: the per-node form of check 4 of -05, for the
// record form that carries peaks as a list. A peak of the other log hash
// fails it with commitment-length.
func CheckNodeValues(profile SignatureProfile, accumulators ...[][]byte) error {
	for _, peaks := range accumulators {
		for _, peak := range peaks {
			if len(peak) != NodeSize(profile) {
				return sigErr("commitment-length")
			}
		}
	}
	return nil
}

// CheckCommitmentLengths is check 4 of -05 "Checking a Checkpoint" on a
// checkpoint payload: log_size and prev_size are complete MMR sizes, and
// commitment and prev_commitment are NodeSize(profile) bytes per peak of
// their size. A checkpoint that mixes the two log hashes fails it with
// commitment-length.
func CheckCommitmentLengths(payload []byte, profile SignatureProfile) error {
	// The commitments are read as raw items so that only a CBOR byte string
	// counts: the decoder would also turn an array of integers into a []byte.
	var claims struct {
		LogSize        *uint64         `cbor:"log_size"`
		PrevSize       *uint64         `cbor:"prev_size"`
		Commitment     cbor.RawMessage `cbor:"commitment"`
		PrevCommitment cbor.RawMessage `cbor:"prev_commitment"`
	}
	if err := claimsDecode.Unmarshal(payload, &claims); err != nil || claims.LogSize == nil || claims.PrevSize == nil {
		return sigErr("payload-malformed")
	}
	commitment, ok := byteString(claims.Commitment)
	if !ok {
		return sigErr("payload-malformed")
	}
	prevCommitment, ok := byteString(claims.PrevCommitment)
	if !ok {
		return sigErr("payload-malformed")
	}
	for _, f := range []struct {
		size       uint64
		commitment []byte
	}{{*claims.LogSize, commitment}, {*claims.PrevSize, prevCommitment}} {
		leaves, ok := mmr.LeafCount(f.size)
		if !ok {
			return sigErr("payload-malformed")
		}
		if len(f.commitment) != NodeSize(profile)*bits.OnesCount64(leaves) {
			return sigErr("commitment-length")
		}
	}
	return nil
}

// byteString returns the content of a raw CBOR item that is a byte string, and
// false for an absent item or any other type.
func byteString(raw cbor.RawMessage) ([]byte, bool) {
	if len(raw) == 0 || raw[0]>>5 != 2 {
		return nil, false
	}
	var b []byte
	if err := strictDecode.Unmarshal(raw, &b); err != nil || b == nil {
		return nil, false
	}
	return b, true
}
