// SPDX-License-Identifier: Apache-2.0

package checkpoint

import (
	"errors"
	"slices"

	"github.com/action-state-group/checkpointed-local-log/go/mmr"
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
	// OutcomeClaimsNotDeterministic: the signature holds under a covering key
	// (the statement's own kid for Ed25519 with no key list), but the claims
	// map is not in the key order RFC 8949 Section 4.2.1 requires, and that is
	// the only thing wrong with it. Without a covering key, or with a bad
	// signature, such a statement is OutcomeMalformed.
	OutcomeClaimsNotDeterministic Outcome = "claims-not-deterministic"
	// OutcomeEarlierForm: it would verify, but its claims are in the draft -01
	// form (ErrEarlierForm).
	OutcomeEarlierForm Outcome = "earlier-form"
	// OutcomeLaterForm: its protected header states the content type of a
	// later checkpoint form (application/cll-checkpoint-v2 or a higher number)
	// and a covering key's signature verifies. Its payload is not read and
	// nothing in it is vouched for; ParseRecord still refuses it. With no
	// covering key such a statement is OutcomeNoCoveringKey, and with a bad
	// signature OutcomeSignatureInvalid.
	OutcomeLaterForm Outcome = "later-form"
)

// StatementOutcome says why a checkpoint statement does or does not verify.
//
// A covering key is a signer trusted for the statement's log, for its
// algorithm, whose key identifier is the statement's kid.
//
// A nil trusted means no key list: an Ed25519 statement is checked under the
// key its kid carries, and an ML-DSA statement and a statement of a later form
// have no covering key. A non-nil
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
	var later laterFormError
	if errors.As(err, &later) {
		return laterFormOutcome(statement, later.record, trusted), false
	}
	if err != nil {
		// Fails only for the order of its claims when it reads without it.
		if record, err = parseRecord(mmr.SHA256, statement, false); err != nil {
			return OutcomeMalformed, false
		}
		orderOnly = true
	}
	var message cose.Sign1Message
	if err := unmarshalSign1(statement, &message); err != nil || len(message.Signature) != SignatureLength(record.Alg) {
		return OutcomeMalformed, orderOnly
	}
	// Only a key list can verify ML-DSA, so its rules apply to such a
	// statement even when the caller gave none.
	if trusted == nil && isEd25519(record.Alg) {
		// Checked under the key its kid carries.
		if record.verifySignature() != nil {
			return OutcomeSignatureInvalid, orderOnly
		}
		return record.verified(orderOnly), orderOnly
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
		if record.verifySignatureWith(signer) == nil {
			return record.verified(orderOnly), orderOnly
		}
		outcome = OutcomeSignatureInvalid
	}
	return outcome, orderOnly
}

// laterFormOutcome is StatementOutcome for a statement that states a later
// form's content type; record holds the fields of its protected header.
func laterFormOutcome(statement []byte, record Record, trusted []TrustedSigner) Outcome {
	var message cose.Sign1Message
	if err := unmarshalSign1(statement, &message); err != nil || len(message.Signature) != SignatureLength(record.Alg) {
		return OutcomeMalformed
	}
	if trusted != nil || !isEd25519(record.Alg) {
		if _, err := VerifySignatureProfile(statement, TrustedKey{}, ProfileDefault); !IsSignatureError(err, "alg-key-mismatch") {
			return OutcomeMalformed
		}
	}
	outcome := OutcomeNoCoveringKey
	for _, signer := range trusted {
		if !signer.covers(record) {
			continue
		}
		if _, err := VerifySignatureProfile(statement, signer.key, signer.profile); err == nil {
			return OutcomeLaterForm
		}
		outcome = OutcomeSignatureInvalid
	}
	return outcome
}

// verified names a statement whose checks all pass. One also out of key order
// is named for that by StatementOutcome.
func (r Record) verified(orderOnly bool) Outcome {
	if r.earlierForm && !orderOnly {
		return OutcomeEarlierForm
	}
	return OutcomeVerified
}

func (t TrustedSigner) covers(record Record) bool {
	if t.issuer != record.signedIssuer || t.logID != record.signedLog || !keyFitsAlg(t.key, record.Alg) || !acceptedAlg(record.Alg, t.profile) {
		return false
	}
	kid, err := t.KeyID()
	return err == nil && kid == record.KeyID
}

// rust020ClaimOrders are the top-level claim names, in wire order, that the
// Rust 0.2.0 writer (checkpoint_to_cose) produced: the six it always writes,
// then cadence when given, then consistency_proof when given. Rust 0.1.0 wrote
// the same prefix, so the same lists cover it.
var rust020ClaimOrders = [][]string{
	{"kind", "log_size", "commitment", "prev_size", "prev_commitment", "issued_at"},
	{"kind", "log_size", "commitment", "prev_size", "prev_commitment", "issued_at", "cadence"},
	{"kind", "log_size", "commitment", "prev_size", "prev_commitment", "issued_at", "consistency_proof"},
	{"kind", "log_size", "commitment", "prev_size", "prev_commitment", "issued_at", "cadence", "consistency_proof"},
}

// OutcomeDetail is StatementOutcome and one fact more.
//
// Rust020Order is true only when Outcome is OutcomeClaimsNotDeterministic and
// the claims map's top-level keys are, in wire order, one of the four key lists
// the Rust 0.2.0 writer produced (and earlier Rust releases). True when the
// claims are in the order the Rust 0.2.0 writer used. It does not show which
// software wrote the statement, never makes a statement valid, and is not a
// check to use in place of Outcome.
//
// Claims, for OutcomeClaimsNotDeterministic only (its signature holds under a
// covering key and claim order is its only fault), is what ParseRecord returns
// for the statement had its claims been in order; ClaimsIssuedAt is the
// signed issued_at text, which Claims.Timestamp does not keep (the offset,
// trailing zeros and digits past the ninth). Both are nil and empty for every
// other outcome.
type OutcomeDetail struct {
	Outcome        Outcome
	Rust020Order   bool
	Claims         *Record
	ClaimsIssuedAt string
}

// StatementOutcomeDetail is StatementOutcome, with whether an
// OutcomeClaimsNotDeterministic statement's claim order is one the Rust 0.2.0
// writer produced.
func StatementOutcomeDetail(statement []byte, trusted []TrustedSigner) OutcomeDetail {
	detail := OutcomeDetail{Outcome: StatementOutcome(statement, trusted)}
	if detail.Outcome != OutcomeClaimsNotDeterministic {
		return detail
	}
	if record, err := parseRecord(mmr.SHA256, statement, false); err == nil {
		detail.Claims, detail.ClaimsIssuedAt = &record, record.issuedAt
	}
	var message cose.Sign1Message
	if err := unmarshalSign1(statement, &message); err != nil {
		return detail
	}
	names, err := claimNames(message.Payload)
	detail.Rust020Order = err == nil && slices.ContainsFunc(rust020ClaimOrders, func(order []string) bool {
		return slices.Equal(order, names)
	})
	return detail
}
