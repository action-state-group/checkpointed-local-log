// SPDX-License-Identifier: Apache-2.0

package checkpoint

import "github.com/veraison/go-cose"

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
	// OutcomeClaimsNotDeterministic: the signature holds under a covering key
	// (the statement's own kid for Ed25519 with no key list), but the claims
	// map is not in the key order RFC 8949 Section 4.2.1 requires, and that is
	// the only thing wrong with it. Without a covering key, or with a bad
	// signature, such a statement is OutcomeMalformed.
	OutcomeClaimsNotDeterministic Outcome = "claims-not-deterministic"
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
	outcome, orderOnly := statementOutcome(statement, trusted)
	if !orderOnly {
		return outcome
	}
	// Out of key order, only a statement whose signature holds is named for
	// it; every other outcome is what any statement refused on its claims is.
	if outcome == OutcomeVerified {
		return OutcomeClaimsNotDeterministic
	}
	return OutcomeMalformed
}

// statementOutcome is StatementOutcome for a statement read with its claims'
// key order ignored when orderOnly says that was the only fault.
func statementOutcome(statement []byte, trusted []TrustedSigner) (outcome Outcome, orderOnly bool) {
	record, err := ParseRecord(statement)
	if err != nil {
		// Fails only for the order of its claims when it reads without it.
		if record, err = parseRecord(statement, false); err != nil {
			return OutcomeMalformed, false
		}
		orderOnly = true
	}
	var message cose.Sign1Message
	if err := message.UnmarshalCBOR(statement); err != nil || len(message.Signature) != SignatureLength(record.Alg) {
		return OutcomeMalformed, orderOnly
	}
	// Only a key list can verify ML-DSA, so its rules apply to such a
	// statement even when the caller gave none.
	if trusted == nil && isEd25519(record.Alg) {
		// Checked under the key its kid carries.
		if record.VerifySignature() != nil {
			return OutcomeSignatureInvalid, orderOnly
		}
		return OutcomeVerified, orderOnly
	}
	// A key list also requires the deterministic protected header. With no key
	// at all, VerifySignatureProfile gets as far as the key only for a
	// statement that passes the checks before it.
	if _, err := VerifySignatureProfile(statement, TrustedKey{}, ProfileDefault); !IsSignatureError(err, "alg-key-mismatch") {
		return OutcomeMalformed, orderOnly
	}
	outcome = OutcomeNoCoveringKey
	for _, signer := range trusted {
		if !signer.covers(record) {
			continue
		}
		if record.VerifySignatureWith(signer) == nil {
			return OutcomeVerified, orderOnly
		}
		outcome = OutcomeSignatureInvalid
	}
	return outcome, orderOnly
}

func (t TrustedSigner) covers(record Record) bool {
	if t.logID != record.signedLog || !keyFitsAlg(t.key, record.Alg) || !acceptedAlg(record.Alg, t.profile) {
		return false
	}
	kid, err := t.KeyID()
	return err == nil && kid == record.KeyID
}
