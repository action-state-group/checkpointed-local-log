// SPDX-License-Identifier: Apache-2.0

package checkpoint

import (
	"crypto/ed25519"
	"encoding/hex"

	"github.com/action-state-group/checkpointed-local-log/go/internal/ed25519strict"
	"github.com/veraison/go-cose"
)

// Outcome says why a checkpoint statement does or does not verify.
type Outcome string

const (
	// OutcomeVerified: the statement verifies.
	OutcomeVerified Outcome = "verified"
	// OutcomeNoCoveringKey: it reads as a checkpoint, but no key given covers
	// it, so its signature was not checked.
	OutcomeNoCoveringKey Outcome = "no-covering-key"
	// OutcomeSignatureInvalid: a covering key's signature does not verify.
	OutcomeSignatureInvalid Outcome = "signature-invalid"
	// OutcomeMalformed: it fails a check that needs no key (the COSE shape,
	// the protected header, the claims), whatever keys are given.
	OutcomeMalformed Outcome = "malformed"
)

// StatementOutcome says why a checkpoint statement does or does not verify.
//
// A covering key is a signer trusted for the statement's log, for its
// algorithm, whose key identifier is the statement's kid.
//
// A nil trusted means no key list: an Ed25519 statement is checked under the
// key its kid carries and an ML-DSA statement has no covering key. A non-nil
// slice, even an empty one, is the whole list of keys: the kid is then never a
// key by itself.
func StatementOutcome(statement []byte, trusted []TrustedSigner) Outcome {
	record, err := parseRecord(statement, true)
	if err != nil {
		return OutcomeMalformed
	}
	var message cose.Sign1Message
	if err := message.UnmarshalCBOR(statement); err != nil || len(message.Signature) != SignatureLength(record.Alg) {
		return OutcomeMalformed
	}
	// Only a key list can verify ML-DSA, so its rules apply to such a
	// statement even when the caller gave none.
	if trusted == nil && (record.Alg == AlgEdDSA || record.Alg == AlgEd25519) {
		return selfKeyedOutcome(record, message)
	}
	// A key list also requires the deterministic protected header. With no key
	// at all, VerifySignatureProfile gets as far as the key only for a
	// statement that passes the checks before it.
	if _, err := VerifySignatureProfile(statement, TrustedKey{}, ProfileDefault); !IsSignatureError(err, "alg-key-mismatch") {
		return OutcomeMalformed
	}
	outcome := OutcomeNoCoveringKey
	for _, signer := range trusted {
		if !signer.covers(record) {
			continue
		}
		if record.VerifySignatureWith(signer) == nil {
			return OutcomeVerified
		}
		outcome = OutcomeSignatureInvalid
	}
	return outcome
}

func (t TrustedSigner) covers(record Record) bool {
	if t.logID != record.signedLog || !keyFitsAlg(t.key, record.Alg) || !acceptedAlg(record.Alg, t.profile) {
		return false
	}
	kid, err := t.KeyID()
	return err == nil && kid == record.KeyID
}

// selfKeyedOutcome checks an Ed25519 statement under the key its kid carries,
// over the protected header bytes as they are.
func selfKeyedOutcome(record Record, message cose.Sign1Message) Outcome {
	public, err := hex.DecodeString(record.KeyID)
	if err != nil || len(public) != ed25519.PublicKeySize {
		return OutcomeSignatureInvalid
	}
	verifier := namedVerifier{Verifier: ed25519strict.NewVerifier(public), alg: cose.Algorithm(record.Alg)}
	if message.Verify(nil, verifier) != nil {
		return OutcomeSignatureInvalid
	}
	return OutcomeVerified
}

// namedVerifier is an Ed25519 verifier under whichever of its two COSE
// identifiers, -8 or -19, the statement names.
type namedVerifier struct {
	cose.Verifier
	alg cose.Algorithm
}

func (v namedVerifier) Algorithm() cose.Algorithm { return v.alg }
