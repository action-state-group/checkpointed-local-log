package checkpoint

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"testing"
	"time"

	"github.com/action-state-group/checkpointed-local-log/go/mmr"
	"github.com/stretchr/testify/require"
	"github.com/veraison/go-cose"
)

// heartbeatTree returns a tree of 7 entries (MMR size 11, three peaks).
func heartbeatTree(t *testing.T) *mmr.Tree {
	t.Helper()
	tree, err := mmr.New(nil)
	require.NoError(t, err)
	for index := 1; index <= 7; index++ {
		_, err = tree.AppendHexIdentity(fmt.Sprintf("%064x", index))
		require.NoError(t, err)
	}
	require.Equal(t, uint64(11), tree.Size())
	return tree
}

func heartbeatPayload(t *testing.T, signer *Ed25519Signer, peaks [][]byte) Payload {
	t.Helper()
	root := hex.EncodeToString(mmr.RootFromPeaks(peaks))
	return Payload{
		LogID: "heartbeat-log", KeyID: signer.KeyID(), MMRSize: 11, Root: root,
		PrevSize: 11, PrevRoot: root, Timestamp: time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC),
	}
}

// signClaims signs arbitrary wire claims, so verifier checks can be exercised
// on statements the signer itself refuses to make.
func signClaims(t *testing.T, private ed25519.PrivateKey, logID string, claims wireClaims01) []byte {
	t.Helper()
	payload, err := canonicalCBOR.Marshal(claims)
	require.NoError(t, err)
	return signRaw(t, private, logID, payload)
}

// signRaw signs an already encoded claims payload.
func signRaw(t *testing.T, private ed25519.PrivateKey, logID string, payload []byte) []byte {
	t.Helper()
	message := cose.NewSign1Message()
	message.Headers.Protected.SetAlgorithm(cose.AlgorithmEdDSA)
	message.Headers.Protected[cose.HeaderLabelContentType] = ContentType
	message.Headers.Protected[cose.HeaderLabelKeyID] = []byte(private.Public().(ed25519.PublicKey))
	_, err := message.Headers.Protected.SetCWTClaims(cose.CWTClaims{cose.CWTClaimIssuer: logID, cose.CWTClaimSubject: logID})
	require.NoError(t, err)
	message.Payload = payload
	coseSigner, err := cose.NewSigner(cose.AlgorithmEdDSA, private)
	require.NoError(t, err)
	require.NoError(t, message.Sign(rand.Reader, nil, coseSigner))
	encoded, err := message.MarshalCBOR()
	require.NoError(t, err)
	return encoded
}

func TestHeartbeatCheckpointSignsAndVerifiesWithoutProof(t *testing.T) {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	signer, err := NewEd25519Signer(private)
	require.NoError(t, err)
	peaks, err := heartbeatTree(t).PeakHashesAt(11)
	require.NoError(t, err)
	payload, err := heartbeatPayload(t, signer, peaks).CanonicalJSON()
	require.NoError(t, err)

	statement, err := signer.SignCheckpoint(t.Context(), payload, peaks, peaks, nil)
	require.NoError(t, err)
	record, err := ParseRecord(statement)
	require.NoError(t, err)
	require.Nil(t, record.ConsistencyProof)
	require.Equal(t, record.MMRSize, record.PrevSize)
	require.Equal(t, record.Root, record.PrevRoot)
	require.Equal(t, record.NewPeaks, record.PrevPeaks)
	require.NoError(t, record.VerifySignature())
	require.NoError(t, signer.VerifyCheckpoint(payload, statement))
}

func TestHeartbeatCheckpointMakeRefusals(t *testing.T) {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	signer, err := NewEd25519Signer(private)
	require.NoError(t, err)
	tree := heartbeatTree(t)
	peaks, err := tree.PeakHashesAt(11)
	require.NoError(t, err)
	base := heartbeatPayload(t, signer, peaks)
	payload, err := base.CanonicalJSON()
	require.NoError(t, err)

	proof, err := tree.ConsistencyProof(11, 11)
	require.NoError(t, err)
	_, err = signer.SignCheckpoint(t.Context(), payload, peaks, peaks, &proof)
	require.ErrorContains(t, err, "did not grow cannot carry a consistency proof")

	changed := base
	changed.PrevRoot = hex.EncodeToString(bytes.Repeat([]byte{0x01}, 32))
	_, err = changed.CanonicalJSON()
	require.ErrorContains(t, err, "invalid checkpoint predecessor")

	_, err = encodeWireClaims(base, peaks, [][]byte{peaks[0], peaks[1], bytes.Repeat([]byte{0x01}, 32)}, nil, nil)
	require.Error(t, err)

	shrunk := base
	shrunk.PrevSize = 18
	_, err = shrunk.CanonicalJSON()
	require.ErrorContains(t, err, "invalid checkpoint predecessor")
}

func TestHeartbeatCheckpointVerifyRefusals(t *testing.T) {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	tree := heartbeatTree(t)
	peaks, err := tree.PeakHashesAt(11)
	require.NoError(t, err)
	commitment, err := mmr.CommitmentObject(peaks)
	require.NoError(t, err)
	proof, err := tree.ConsistencyProof(11, 11)
	require.NoError(t, err)
	otherPeaks := [][]byte{peaks[0], peaks[1], bytes.Repeat([]byte{0x01}, 32)}
	otherCommitment, err := mmr.CommitmentObject(otherPeaks)
	require.NoError(t, err)
	twoPeaks, err := mmr.CommitmentObject(peaks[:2])
	require.NoError(t, err)
	heartbeat := func() wireClaims01 {
		return wireClaims01{
			Kind: wireKind, LogSize: 11, Commitment: commitment, PrevSize: 11,
			PrevCommitment: commitment, IssuedAt: "2026-12-01T12:00:00Z",
		}
	}

	_, err = ParseRecord(signClaims(t, private, "heartbeat-log", heartbeat()))
	require.NoError(t, err, "the unmodified heartbeat must verify")

	for _, test := range []struct {
		name   string
		mutate func(*wireClaims01)
		want   string
	}{
		{"carries a consistency proof", func(c *wireClaims01) {
			c.ConsistencyProof = &wireConsistencyProof{SizeA: 11, SizeB: 11, OldPeaks: proof.OldPeaks, Witness: proof.Witness, NewPeaks: proof.NewPeaks}
		}, "did not grow cannot carry a consistency proof"},
		{"commitment differs from prev_commitment", func(c *wireClaims01) { c.Commitment = otherCommitment }, "must repeat its previous commitment"},
		{"prev_commitment differs from commitment", func(c *wireClaims01) { c.PrevCommitment = otherCommitment }, "must repeat its previous commitment"},
		{"sizes are not complete MMR sizes", func(c *wireClaims01) { c.LogSize, c.PrevSize = 12, 12 }, "not complete MMR sizes"},
		{"prev_size past log_size", func(c *wireClaims01) { c.PrevSize = 18 }, "not complete MMR sizes in order"},
		{"peak counts do not match the size", func(c *wireClaims01) { c.Commitment, c.PrevCommitment = twoPeaks, twoPeaks }, "peak count"},
	} {
		t.Run(test.name, func(t *testing.T) {
			claims := heartbeat()
			test.mutate(&claims)
			_, err := ParseRecord(signClaims(t, private, "heartbeat-log", claims))
			require.ErrorContains(t, err, test.want)
		})
	}
}

// Checks 3 and 4 apply to a first checkpoint too, which carries no proof.
func TestFirstCheckpointSizeAndPeakChecks(t *testing.T) {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	peaks, err := heartbeatTree(t).PeakHashesAt(11)
	require.NoError(t, err)
	commitment, err := mmr.CommitmentObject(peaks)
	require.NoError(t, err)
	first := wireClaims01{Kind: wireKind, LogSize: 11, Commitment: commitment, PrevCommitment: []byte{}, IssuedAt: "2026-12-01T12:00:00Z"}
	_, err = ParseRecord(signClaims(t, private, "first-log", first))
	require.NoError(t, err)

	incomplete := first
	incomplete.LogSize = 12
	_, err = ParseRecord(signClaims(t, private, "first-log", incomplete))
	require.ErrorContains(t, err, "not complete MMR sizes")

	wrongCount := first
	wrongCount.LogSize = 7
	_, err = ParseRecord(signClaims(t, private, "first-log", wrongCount))
	require.ErrorContains(t, err, "peak count")
}
