package checkpoint

import (
	"crypto/mldsa"
	"crypto/sha512"
	"encoding/hex"
	"testing"
	"time"

	"github.com/action-state-group/checkpointed-local-log/go/mmr"
	"github.com/stretchr/testify/require"
)

// sha384Log builds an MMR_SHA384 tree of n entries (SHA-384 digests).
func sha384Log(t *testing.T, tree *mmr.Tree, from, to int) {
	t.Helper()
	for n := from; n < to; n++ {
		digest := sha512.Sum384([]byte{byte(n)})
		_, err := tree.Append(digest[:])
		require.NoError(t, err)
	}
}

func sha384Checkpoint(t *testing.T, signer *MLDSASigner, tree *mmr.Tree, prevSize uint64, prev Record, when time.Time) (Record, []byte) {
	t.Helper()
	root, err := tree.Root()
	require.NoError(t, err)
	payload := Payload{LogID: "cnsa-log", KeyID: signer.KeyID(), MMRSize: tree.Size(), Root: hex.EncodeToString(root), Timestamp: when}.WithHash(mmr.SHA384)
	var previousPeaks [][]byte
	var proof *mmr.ConsistencyProof
	if prevSize > 0 {
		payload.PrevSize, payload.PrevRoot = prevSize, prev.Root
		previousPeaks = prev.NewPeaks
		consistency, err := tree.ConsistencyProof(prevSize, tree.Size())
		require.NoError(t, err)
		proof = &consistency
	}
	body, err := payload.CanonicalJSON()
	require.NoError(t, err)
	peaks, err := tree.PeakHashesAt(tree.Size())
	require.NoError(t, err)
	statement, err := signer.SignCheckpoint(t.Context(), body, peaks, previousPeaks, proof)
	require.NoError(t, err)
	record, err := ParseRecordWith(mmr.SHA384, statement)
	require.NoError(t, err)
	return record, statement
}

// A CNSA 2.0 signer signs checkpoints over an MMR_SHA384 tree, the second with
// a consistency proof, and they read back, verify under the trusted key and
// are refused by a SHA-256 reader.
func TestCNSA2SignerSignsCheckpointsOverAnMMRSHA384Tree(t *testing.T) {
	signer := newTestMLDSASigner(t, mldsa.MLDSA87(), ProfileCNSA2)
	require.Equal(t, mmr.SHA384, signer.Hash())
	tree, err := mmr.NewWithHash(mmr.SHA384, nil)
	require.NoError(t, err)
	sha384Log(t, tree, 0, 3)
	first, firstStatement := sha384Checkpoint(t, signer, tree, 0, Record{}, time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC))
	sha384Log(t, tree, 3, 8)
	second, secondStatement := sha384Checkpoint(t, signer, tree, first.MMRSize, first, time.Date(2026, 12, 16, 12, 1, 0, 0, time.UTC))

	require.Len(t, first.Root, 96)
	require.Len(t, second.PrevRoot, 96)
	require.NotNil(t, second.ConsistencyProof)
	for _, peak := range second.NewPeaks {
		require.Len(t, peak, 48)
	}
	trusted := trustedFor(t, signer, "cnsa-log")
	require.NoError(t, first.VerifySignatureWith(trusted))
	require.NoError(t, second.VerifySignatureWith(trusted))
	require.NoError(t, signer.VerifyCheckpoint(mustPayload(t, second), secondStatement))

	_, err = ParseRecord(firstStatement)
	require.True(t, IsSignatureError(err, "commitment-length"), "got %v", err)
	require.ErrorContains(t, err, "sha256")
}

func mustPayload(t *testing.T, record Record) []byte {
	t.Helper()
	body, err := record.Payload().CanonicalJSON()
	require.NoError(t, err)
	return body
}

// A default-profile key does not vouch for a 48-byte checkpoint: its kid is a
// SHA-256 thumbprint, and a record read as an MMR_SHA384 log verifies only
// under the CNSA 2.0 profile.
func TestDefaultProfileKeyDoesNotVerifyAnMMRSHA384Record(t *testing.T) {
	signer := newTestMLDSASigner(t, mldsa.MLDSA87(), ProfileCNSA2)
	tree, err := mmr.NewWithHash(mmr.SHA384, nil)
	require.NoError(t, err)
	sha384Log(t, tree, 0, 3)
	record, _ := sha384Checkpoint(t, signer, tree, 0, Record{}, time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC))
	defaultTrusted, err := NewTrustedSigner("cnsa-log", signer.trusted.key, ProfileDefault)
	require.NoError(t, err)
	require.Error(t, record.VerifySignatureWith(defaultTrusted), "kid or width refuses it")
	require.NoError(t, record.VerifySignatureWith(trustedFor(t, signer, "cnsa-log")))
}

// The self-contained Ed25519 check is the default profile's: a record read as
// an MMR_SHA384 log is refused there.
func TestEd25519SelfVerificationRefusesAnMMRSHA384Record(t *testing.T) {
	record := Record{Alg: AlgEd25519, hash: mmr.SHA384}
	require.True(t, IsSignatureError(record.VerifySignature(), "commitment-length"))
}
