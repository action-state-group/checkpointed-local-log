package main

import (
	"errors"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"time"

	"github.com/action-state-group/checkpointed-local-log/go/checkpoint"
	"github.com/action-state-group/checkpointed-local-log/go/mmr"
)

const timestamp = "2026-08-27T12:34:56Z"

func main() {
	if len(os.Args) != 3 {
		panic("usage: go-checkpoint <write|write-heartbeat|write-legacy|write-heartbeat-legacy|write-grown-legacy|verify|verify-legacy|write-mldsa65|write-mldsa87|verify-mldsa65|verify-mldsa87|write-cnsa2|verify-cnsa2> <checkpoint.cose>")
	}
	var err error
	switch os.Args[1] {
	case "write":
		err = writeCheckpoint(os.Args[2], shapeFirst, false)
	case "write-heartbeat":
		err = writeCheckpoint(os.Args[2], shapeHeartbeat, false)
	case "write-legacy":
		err = writeCheckpoint(os.Args[2], shapeFirst, true)
	case "write-heartbeat-legacy":
		err = writeCheckpoint(os.Args[2], shapeHeartbeat, true)
	case "write-grown-legacy":
		err = writeCheckpoint(os.Args[2], shapeGrown, true)
	case "verify":
		err = verifyCheckpoint(os.Args[2], false)
	case "verify-legacy":
		err = verifyCheckpoint(os.Args[2], true)
	case "write-mldsa65":
		err = writeMLDSACheckpoint(os.Args[2], mldsa.MLDSA65())
	case "write-mldsa87":
		err = writeMLDSACheckpoint(os.Args[2], mldsa.MLDSA87())
	case "verify-mldsa65":
		err = verifyMLDSACheckpoint(os.Args[2], mldsa.MLDSA65())
	case "verify-mldsa87":
		err = verifyMLDSACheckpoint(os.Args[2], mldsa.MLDSA87())
	case "write-cnsa2":
		err = writeCNSA2Checkpoint(os.Args[2])
	case "verify-cnsa2":
		err = verifyCNSA2Checkpoint(os.Args[2])
	default:
		err = fmt.Errorf("mode must be write or verify")
	}
	if err != nil {
		panic(err)
	}
}

type shape int

const (
	shapeFirst     shape = iota // the first checkpoint of the log
	shapeHeartbeat              // the log cut against itself (CLL -02 check 7)
	shapeGrown                  // 3 leaves over the 1 leaf of the first checkpoint, with a proof
)

// leafValue is the -02 leaf SHA-256(0x00 || entry), which every
// implementation's interop fixture names explicitly rather than taking the
// library's default leaf format, so the statements stay accepted by the AAC
// interop profiles (which require it).
func leafValue(fill byte) []byte {
	sum := sha256.Sum256(append([]byte{0x00}, bytes.Repeat([]byte{fill}, 32)...))
	return sum[:]
}

// seed is the fixture's key seed, bytes 0 to 31, for Ed25519 and ML-DSA.
func seed() []byte {
	seed := make([]byte, ed25519.SeedSize)
	for index := range seed {
		seed[index] = byte(index)
	}
	return seed
}

// mldsaSigner is the fixture's ML-DSA-65 or ML-DSA-87 signer.
func mldsaSigner(params mldsa.Parameters) (*checkpoint.MLDSASigner, error) {
	private, err := mldsa.NewPrivateKey(params, seed())
	if err != nil {
		return nil, err
	}
	return checkpoint.NewMLDSASigner(private, checkpoint.ProfileDefault)
}

// writeCheckpoint writes a first checkpoint, a heartbeat (same size and
// peaks, no proof) or a grown checkpoint, in the -04 form or with legacy the
// -01 form (Ed25519Signer.SignCheckpointLegacy).
func writeCheckpoint(path string, kind shape, legacy bool) error {
	signer, err := checkpoint.NewEd25519Signer(ed25519.NewKeyFromSeed(seed()))
	if err != nil {
		return err
	}
	sign := signer.SignCheckpoint
	if legacy {
		sign = signer.SignCheckpointLegacy
	}
	return writeSigned(path, kind, signer.KeyID(), sign)
}

// writeMLDSACheckpoint writes the grown checkpoint (with a consistency
// proof) signed by the fixture's ML-DSA key of params.
func writeMLDSACheckpoint(path string, params mldsa.Parameters) error {
	signer, err := mldsaSigner(params)
	if err != nil {
		return err
	}
	return writeSigned(path, shapeGrown, signer.KeyID(), signer.SignCheckpoint)
}

type signFunc func(ctx context.Context, payload []byte, newPeaks, prevPeaks [][]byte, proof *mmr.ConsistencyProof) ([]byte, error)

func writeSigned(path string, kind shape, keyID string, sign signFunc) error {
	tree, err := mmr.New(nil)
	if err != nil {
		return err
	}
	if _, err := tree.AppendLeafValue(leafValue(0x11)); err != nil {
		return err
	}
	firstSize := tree.Size()
	if kind == shapeGrown {
		for _, fill := range []byte{0x12, 0x13} {
			if _, err := tree.AppendLeafValue(leafValue(fill)); err != nil {
				return err
			}
		}
	}
	return signTree(path, tree, firstSize, kind, keyID, sign)
}

// signTree signs the checkpoint of kind over tree, whose first checkpoint
// was at firstSize, as a log of the tree's hash.
func signTree(path string, tree *mmr.Tree, firstSize uint64, kind shape, keyID string, sign signFunc) error {
	peaks, err := tree.PeakHashesAt(tree.Size())
	if err != nil {
		return err
	}
	issuedAt, err := time.Parse(time.RFC3339Nano, timestamp)
	if err != nil {
		return err
	}
	fields := checkpoint.Payload{
		LogID:     "interop-log",
		KeyID:     keyID,
		MMRSize:   tree.Size(),
		Timestamp: issuedAt,
	}.WithHash(tree.Hash())
	root, err := tree.Root()
	if err != nil {
		return err
	}
	fields.Root = hex.EncodeToString(root)
	var prevPeaks [][]byte
	var proof *mmr.ConsistencyProof
	switch kind {
	case shapeHeartbeat:
		fields.PrevSize, fields.PrevRoot, prevPeaks = fields.MMRSize, fields.Root, peaks
	case shapeGrown:
		prevPeaks, err = tree.PeakHashesAt(firstSize)
		if err != nil {
			return err
		}
		fields.PrevSize, fields.PrevRoot = firstSize, hex.EncodeToString(mmr.RootFromPeaksWith(tree.Hash(), prevPeaks))
		grown, err := tree.ConsistencyProof(firstSize, tree.Size())
		if err != nil {
			return err
		}
		proof = &grown
	}
	payload, err := fields.CanonicalJSON()
	if err != nil {
		return err
	}
	statement, err := sign(context.Background(), payload, peaks, prevPeaks, proof)
	if err != nil {
		return err
	}
	return os.WriteFile(path, statement, 0o600)
}

// verifyCheckpoint verifies a current-form statement. With legacy the statement
// must be refused by the default read as the earlier form and pass the named one.
func verifyCheckpoint(path string, legacy bool) error {
	statement, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	record, err := checkpoint.ParseRecord(statement)
	if err != nil {
		return err
	}
	if err := record.VerifySignature(); legacy != errors.Is(err, checkpoint.ErrEarlierForm) || (!legacy && err != nil) {
		return fmt.Errorf("default verify: %v", err)
	}
	if legacy {
		if err := record.VerifyEarlierFormSignature(); err != nil {
			return err
		}
	}
	if actual := record.Timestamp.UTC().Format(time.RFC3339Nano); actual != timestamp {
		return fmt.Errorf("timestamp = %q, want %q", actual, timestamp)
	}
	fmt.Printf("log_id=%s mmr_size=%d timestamp=%s\n", record.LogID, record.MMRSize, timestamp)
	return nil
}

// verifyMLDSACheckpoint verifies an ML-DSA checkpoint of the fixture's log
// under the fixture's key of params alone, so a statement of the other
// parameter set, or under another key, is refused.
func verifyMLDSACheckpoint(path string, params mldsa.Parameters) error {
	statement, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	signer, err := mldsaSigner(params)
	if err != nil {
		return err
	}
	trusted, err := signer.TrustedSigner("interop-log")
	if err != nil {
		return err
	}
	if outcome := checkpoint.StatementOutcome(statement, []checkpoint.TrustedSigner{trusted}); outcome != checkpoint.OutcomeVerified {
		return fmt.Errorf("Go rejected checkpoint: %s", outcome)
	}
	record, err := checkpoint.ParseRecord(statement)
	if err != nil {
		return err
	}
	if err := record.VerifySignatureWith(trusted); err != nil {
		return err
	}
	// The ML-DSA writers cut the grown checkpoint: 3 leaves over 1.
	if record.PrevSize != 1 || record.MMRSize != 4 {
		return fmt.Errorf("sizes = (%d, %d), want the grown checkpoint (1, 4)", record.PrevSize, record.MMRSize)
	}
	if record.Alg != signer.Algorithm() || record.KeyID != signer.KeyID() {
		return fmt.Errorf("alg %d kid %s, want %d %s", record.Alg, record.KeyID, signer.Algorithm(), signer.KeyID())
	}
	if actual := record.Timestamp.UTC().Format(time.RFC3339Nano); actual != timestamp {
		return fmt.Errorf("timestamp = %q, want %q", actual, timestamp)
	}
	fmt.Printf("log_id=%s mmr_size=%d prev_size=%d alg=%d\n", record.LogID, record.MMRSize, record.PrevSize, record.Alg)
	return nil
}

// cnsa2Signer is the fixture's ML-DSA-87 signer under the CNSA 2.0 profile.
func cnsa2Signer() (*checkpoint.MLDSASigner, error) {
	private, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), seed())
	if err != nil {
		return nil, err
	}
	return checkpoint.NewMLDSASigner(private, checkpoint.ProfileCNSA2)
}

// writeCNSA2Checkpoint writes the grown checkpoint of an MMR_SHA384 log
// (entries of 48 bytes of 0x11, then 0x12 and 0x13) signed by the fixture's
// ML-DSA-87 key under the CNSA 2.0 profile.
func writeCNSA2Checkpoint(path string) error {
	signer, err := cnsa2Signer()
	if err != nil {
		return err
	}
	tree, err := mmr.NewWithHash(mmr.SHA384, nil)
	if err != nil {
		return err
	}
	if _, err := tree.Append(bytes.Repeat([]byte{0x11}, 48)); err != nil {
		return err
	}
	firstSize := tree.Size()
	for _, fill := range []byte{0x12, 0x13} {
		if _, err := tree.Append(bytes.Repeat([]byte{fill}, 48)); err != nil {
			return err
		}
	}
	return signTree(path, tree, firstSize, shapeGrown, signer.KeyID(), signer.SignCheckpoint)
}

// verifyCNSA2Checkpoint verifies a CNSA 2.0 checkpoint of the fixture's log
// under the fixture's ML-DSA-87 key and the CNSA 2.0 profile alone, so a
// default-profile statement, or one over an MMR_SHA256 log, is refused.
func verifyCNSA2Checkpoint(path string) error {
	statement, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	signer, err := cnsa2Signer()
	if err != nil {
		return err
	}
	trusted, err := signer.TrustedSigner("interop-log")
	if err != nil {
		return err
	}
	record, err := checkpoint.ParseRecordWith(mmr.SHA384, statement)
	if err != nil {
		return fmt.Errorf("Go rejected checkpoint: %w", err)
	}
	if err := record.VerifySignatureWith(trusted); err != nil {
		return fmt.Errorf("Go rejected checkpoint: %w", err)
	}
	tree, err := mmr.NewWithHash(mmr.SHA384, nil)
	if err != nil {
		return err
	}
	for _, fill := range []byte{0x11, 0x12, 0x13} {
		if _, err := tree.Append(bytes.Repeat([]byte{fill}, 48)); err != nil {
			return err
		}
	}
	root, err := tree.Root()
	if err != nil {
		return err
	}
	if record.PrevSize != 1 || record.MMRSize != 4 || record.Root != hex.EncodeToString(root) {
		return fmt.Errorf("sizes (%d, %d) root %s, want the grown checkpoint (1, 4) root %x", record.PrevSize, record.MMRSize, record.Root, root)
	}
	if record.Alg != signer.Algorithm() || record.KeyID != signer.KeyID() || len(record.KeyID) != 96 {
		return fmt.Errorf("alg %d kid %s, want %d %s", record.Alg, record.KeyID, signer.Algorithm(), signer.KeyID())
	}
	if actual := record.Timestamp.UTC().Format(time.RFC3339Nano); actual != timestamp {
		return fmt.Errorf("timestamp = %q, want %q", actual, timestamp)
	}
	fmt.Printf("log_id=%s mmr_size=%d prev_size=%d alg=%d kid=%s\n", record.LogID, record.MMRSize, record.PrevSize, record.Alg, record.KeyID)
	return nil
}
