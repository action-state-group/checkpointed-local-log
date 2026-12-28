package witness

// "Counting Receipts" of draft-mih-scitt-checkpointed-local-log-04.

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"math/bits"

	"github.com/action-state-group/checkpointed-local-log/go/checkpoint"
)

// ContinuityLabel is the protected header label of cll-continuity: a
// private-use stand-in for the draft's TBD1, to be replaced when IANA assigns
// a label.
const ContinuityLabel = int64(-65538)

// ContinuityPolicy is the verifier's policy, in seconds. No value has a
// default; set all three.
type ContinuityPolicy struct {
	Allowance  uint64
	MaxCadence uint64
	// DefaultCadence is the cadence of a checkpoint with no cadence claim.
	DefaultCadence uint64
}

// ContinuityService is a Transparency Service the verifier counts Receipts
// from, and the raw public key it configured for it: Ed25519 (Receipts under
// COSE -8 or -19), ML-DSA-65 (-49) or ML-DSA-87 (-50), told apart by its
// length. Entries with one ID are one
// service. Configure only services known to apply a Consistency Registration
// Policy.
type ContinuityService struct {
	ID        string
	PublicKey []byte
}

// ContinuityReceipt is a Receipt and the service that issued it.
type ContinuityReceipt struct {
	ServiceID string
	Receipt   []byte
}

// ContinuityRefusal is a Receipt not counted and why.
type ContinuityRefusal struct {
	ServiceID, Reason string
}

// ContinuityResult holds the services counted, each once, and the Receipts
// refused.
type ContinuityResult struct {
	Counted map[string]bool
	Refused []ContinuityRefusal
}

// CountReceipts counts receipts for statement, a signed checkpoint in the
// current wire form, as of now (seconds). producer is the raw Ed25519,
// ML-DSA-65 or ML-DSA-87 key the verifier trusts for the log. A checkpoint that fails the checkpoint checks
// counts nothing. A service's log entry for a checkpoint is taken to be the
// SHA-256 of its signed COSE_Sign1 with the unprotected header emptied
// (checkpoint.EntryStatement), so a header added after registration does not
// change what its Receipts bind. An error reports a service key that
// is none of those.
func CountReceipts(statement []byte, receipts []ContinuityReceipt, services []ContinuityService, policy ContinuityPolicy, producer []byte, now int64) (ContinuityResult, error) {
	return CountReceiptsWithProfile(statement, receipts, services, policy, producer, now, checkpoint.ProfileDefault)
}

// CountReceiptsWithProfile is CountReceipts with the checkpoint checked under
// profile (checkpoint.VerifyWire02WithProfile). The profile does not change the
// Receipts: a service's entry and the digest it names are SHA-256. An unknown
// profile is an error.
func CountReceiptsWithProfile(statement []byte, receipts []ContinuityReceipt, services []ContinuityService, policy ContinuityPolicy, producer []byte, now int64, profile checkpoint.SignatureProfile) (ContinuityResult, error) {
	result := ContinuityResult{Counted: map[string]bool{}}
	keys := make([]checkpoint.TrustedKey, len(services))
	for i, service := range services {
		key, err := checkpoint.RawTrustedKey(service.PublicKey)
		if err != nil {
			return result, fmt.Errorf("service %q: %w", service.ID, err)
		}
		keys[i] = key
	}
	if profile != checkpoint.ProfileDefault && profile != checkpoint.ProfileCNSA2 {
		return result, fmt.Errorf("unknown signature profile %d", profile)
	}
	decoded, err := checkpoint.VerifyWire02WithProfile(statement, producer, profile)
	var cadence uint64
	if err == nil {
		cadence, err = continuityCadence(decoded, policy)
	}
	if err != nil {
		for _, r := range receipts {
			reason := "checkpoint: " + err.Error()
			if errors.Is(err, checkpoint.ErrClaimsOutOfOrder) {
				reason = "not counted: " + err.Error()
			}
			result.Refused = append(result.Refused, ContinuityRefusal{r.ServiceID, reason})
		}
		return result, nil
	}
	entryStatement, err := checkpoint.EntryStatement(statement)
	if err != nil {
		return result, err
	}
	entry := sha256.Sum256(entryStatement)
	for _, r := range receipts {
		reason := "service not configured"
		for i, service := range services {
			if service.ID != r.ServiceID {
				continue
			}
			if reason = refusal(decoded, r.Receipt, entry[:], keys[i], policy, cadence, now); reason == "" {
				break
			}
		}
		if reason == "" {
			result.Counted[r.ServiceID] = true
		} else {
			result.Refused = append(result.Refused, ContinuityRefusal{r.ServiceID, reason})
		}
	}
	return result, nil
}

func continuityCadence(cp checkpoint.Wire02, policy ContinuityPolicy) (uint64, error) {
	cadence := policy.DefaultCadence
	if raw, present := cp.Claims["cadence"]; present {
		value, ok := raw.(uint64)
		if !ok {
			return 0, fmt.Errorf("cadence claim is not an unsigned integer")
		}
		cadence = value
	}
	return min(cadence, policy.MaxCadence), nil
}

// refusal returns why a Receipt is not counted, or "".
func refusal(cp checkpoint.Wire02, receipt, entry []byte, key checkpoint.TrustedKey, policy ContinuityPolicy, cadence uint64, now int64) string {
	headers, ok := verifiedHeaders(receipt, entry, key)
	if !ok {
		return "receipt does not verify"
	}
	status, named, ok := continuityClaim(headers)
	if !ok {
		return "cll-continuity is absent or malformed"
	}
	if status > 1 || (status == 0 && cp.PrevSize != 0) {
		return "cll-continuity status does not apply"
	}
	if named != cp.Digest {
		return "cll-continuity names another checkpoint"
	}
	cwt, ok := headers[uint64(headerCWTClaims)].(map[any]any)
	if !ok {
		return "iat is absent or not an integer"
	}
	// now - iat and iat - now as unsigned distances, which cannot overflow.
	var age, ahead uint64
	switch iat := cwt[uint64(6)].(type) {
	case uint64: // a CBOR unsigned integer, which may exceed int64
		if now >= 0 && iat <= uint64(now) {
			age = uint64(now) - iat
		} else if now >= 0 {
			ahead = iat - uint64(now)
		} else {
			sum, carry := bits.Add64(iat, uint64(-now), 0)
			if carry != 0 {
				return "iat is in the future"
			}
			ahead = sum
		}
	case int64:
		if iat <= now {
			age = uint64(now) - uint64(iat)
		} else {
			ahead = uint64(iat) - uint64(now)
		}
	default:
		return "iat is absent or not an integer"
	}
	if age > cadence && age-cadence > policy.Allowance {
		return "iat is stale"
	}
	if ahead > policy.Allowance {
		return "iat is in the future"
	}
	return ""
}

// verifiedHeaders returns the protected header of a Receipt that verifies,
// under key, as proof of inclusion of entry.
func verifiedHeaders(receipt, entry []byte, key checkpoint.TrustedKey) (map[any]any, bool) {
	if len(receipt) == 0 || len(receipt) > DefaultMaxResponseBytes {
		return nil, false
	}
	decoded, err := decodeReceiptAlg(receipt, key.Accepts)
	if err != nil {
		return nil, false
	}
	for _, proof := range decoded.proofs {
		root, ok := rootFromProof(entry, proof.index, proof.size, proof.path)
		if !ok || !key.Verify(decoded.alg, sigStructure(decoded.protected, root), decoded.signature) {
			continue
		}
		value, err := strictReceiptItem(decoded.protected, false)
		headers, isMap := value.(map[any]any)
		return headers, err == nil && isMap
	}
	return nil, false
}
