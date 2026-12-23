// SPDX-License-Identifier: Apache-2.0

package witness

import (
	"crypto/sha256"
	"fmt"

	"github.com/fxamacker/cbor/v2"
)

// Continuity is what a verified Receipt says about the witness's continuity
// check: the value of cll-continuity (draft-mih-scitt-checkpointed-local-log-04,
// "Receipt Requirements"), as a fact for the caller. It is not a verdict: a
// Receipt with no assertion still proves inclusion. The assertion means this
// only from a Transparency Service the caller knows to apply a Consistency
// Registration Policy; from any other service the draft defines no meaning.
type Continuity int

const (
	// ContinuityNotAsserted: no usable cll-continuity. The label is absent or
	// malformed, names another checkpoint, or has a status that does not apply.
	// The checkpoint was registered; nothing says it continues the earlier log.
	ContinuityNotAsserted Continuity = iota
	// ContinuityFirstCheckpoint: status 0, the first checkpoint the service
	// holds for the log.
	ContinuityFirstCheckpoint
	// ContinuityChecked: status 1, the service checked that the checkpoint
	// continues the state it held.
	ContinuityChecked
)

// Continuity verifies receipt as Verify does and reports its continuity
// assertion about statement. An error means the Receipt did not verify.
// Freshness (iat) is not judged; CountReceipts counts Receipts.
func (v *ReceiptVerifier) Continuity(statement []byte, receipt Receipt) (Continuity, error) {
	record, protected, err := v.verify(statement, receipt)
	if err != nil {
		return ContinuityNotAsserted, err
	}
	value, err := strictReceiptItem(protected, false)
	if err != nil {
		return ContinuityNotAsserted, fmt.Errorf("decode receipt protected header: %w", err)
	}
	headers, _ := value.(map[any]any)
	digest, err := signedDigest(statement)
	if err != nil {
		return ContinuityNotAsserted, err
	}
	status, named, ok := continuityClaim(headers)
	switch {
	case !ok || named != digest:
		return ContinuityNotAsserted, nil
	case status == 1:
		return ContinuityChecked, nil
	case status == 0 && record.PrevSize == 0:
		return ContinuityFirstCheckpoint, nil
	}
	return ContinuityNotAsserted, nil
}

// continuityClaim reads cll-continuity, [status, checkpoint digest].
func continuityClaim(headers map[any]any) (status uint64, digest [sha256.Size]byte, ok bool) {
	value, isArray := headers[ContinuityLabel].([]any)
	if !isArray || len(value) != 2 {
		return 0, digest, false
	}
	status, statusOK := value[0].(uint64)
	named, namedOK := value[1].([]byte)
	if !statusOK || !namedOK || len(named) != sha256.Size {
		return 0, digest, false
	}
	return status, [sha256.Size]byte(named), true
}

// signedDigest is the digest cll-continuity names: SHA-256 of the
// Sig_structure of a statement whose signature was already checked.
func signedDigest(statement []byte) ([sha256.Size]byte, error) {
	var message cbor.RawTag
	var parts []cbor.RawMessage
	var protected, payload []byte
	err := cbor.Unmarshal(statement, &message)
	if err == nil {
		err = cbor.Unmarshal(message.Content, &parts)
	}
	if err == nil && len(parts) != 4 {
		err = fmt.Errorf("not a COSE_Sign1")
	}
	if err == nil {
		err = cbor.Unmarshal(parts[0], &protected)
	}
	if err == nil {
		err = cbor.Unmarshal(parts[2], &payload)
	}
	if err != nil {
		return [sha256.Size]byte{}, fmt.Errorf("decode checkpoint: %w", err)
	}
	return sha256.Sum256(sigStructure(protected, payload)), nil
}
