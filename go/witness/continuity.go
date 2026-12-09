package witness

// "Counting Receipts" of draft-mih-scitt-checkpointed-local-log-04 (in-tree,
// not yet posted).

import (
	"crypto/ed25519"
	"crypto/sha256"
	"fmt"
	"math/bits"

	"github.com/action-state-group/checkpointed-local-log/go/checkpoint"
	"github.com/action-state-group/checkpointed-local-log/go/internal/ed25519strict"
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
// from, and the Ed25519 key it configured for it. Entries with one ID are one
// service. Configure only services known to apply a Consistency Registration
// Policy.
type ContinuityService struct {
	ID        string
	PublicKey ed25519.PublicKey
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
// current wire form, as of now (seconds). producer is the Ed25519 key the
// verifier trusts for the log. A checkpoint that fails the checkpoint checks
// counts nothing. A service's log entry for a checkpoint is taken to be the
// SHA-256 of its signed COSE_Sign1 bytes. An error reports a service key that
// is not Ed25519.
func CountReceipts(statement []byte, receipts []ContinuityReceipt, services []ContinuityService, policy ContinuityPolicy, producer ed25519.PublicKey, now int64) (ContinuityResult, error) {
	result := ContinuityResult{Counted: map[string]bool{}}
	for _, service := range services {
		if len(service.PublicKey) != ed25519.PublicKeySize {
			return result, fmt.Errorf("service %q needs an Ed25519 public key", service.ID)
		}
	}
	decoded, err := checkpoint.VerifyWire02(statement, producer)
	var cadence uint64
	if err == nil {
		cadence, err = continuityCadence(decoded, policy)
	}
	if err != nil {
		for _, r := range receipts {
			result.Refused = append(result.Refused, ContinuityRefusal{r.ServiceID, "checkpoint: " + err.Error()})
		}
		return result, nil
	}
	entry := sha256.Sum256(statement)
	for _, r := range receipts {
		reason := "service not configured"
		for _, service := range services {
			if service.ID != r.ServiceID {
				continue
			}
			if reason = refusal(decoded, r.Receipt, entry[:], service.PublicKey, policy, cadence, now); reason == "" {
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
func refusal(cp checkpoint.Wire02, receipt, entry []byte, key ed25519.PublicKey, policy ContinuityPolicy, cadence uint64, now int64) string {
	headers, ok := verifiedHeaders(receipt, entry, key)
	if !ok {
		return "receipt does not verify"
	}
	value, ok := headers[ContinuityLabel].([]any)
	if !ok || len(value) != 2 {
		return "cll-continuity is absent or malformed"
	}
	status, statusOK := value[0].(uint64)
	named, namedOK := value[1].([]byte)
	if !statusOK || !namedOK || len(named) != sha256.Size {
		return "cll-continuity is absent or malformed"
	}
	if status > 1 || (status == 0 && cp.PrevSize != 0) {
		return "cll-continuity status does not apply"
	}
	if [sha256.Size]byte(named) != cp.Digest {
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
func verifiedHeaders(receipt, entry []byte, key ed25519.PublicKey) (map[any]any, bool) {
	if len(receipt) == 0 || len(receipt) > DefaultMaxResponseBytes {
		return nil, false
	}
	decoded, err := decodeReceipt(receipt)
	if err != nil {
		return nil, false
	}
	for _, proof := range decoded.proofs {
		root, ok := rootFromProof(entry, proof.index, proof.size, proof.path)
		if !ok || !ed25519strict.Verify(key, sigStructure(decoded.protected, root), decoded.signature) {
			continue
		}
		value, err := strictReceiptItem(decoded.protected, false)
		headers, isMap := value.(map[any]any)
		return headers, err == nil && isMap
	}
	return nil, false
}
