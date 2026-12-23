// SPDX-License-Identifier: Apache-2.0

package witness

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"testing"
	"time"

	"github.com/action-state-group/checkpointed-local-log/go/checkpoint"
	"github.com/action-state-group/checkpointed-local-log/go/mmr"
	"github.com/fxamacker/cbor/v2"
	"github.com/stretchr/testify/require"
)

func TestReceiptContinuity(t *testing.T) {
	logPublic, logPrivate, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	verifier, err := NewReceiptVerifier(logPublic)
	require.NoError(t, err)

	_, statementPrivate, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	signer, err := checkpoint.NewEd25519Signer(statementPrivate)
	require.NoError(t, err)
	tree, err := mmr.New(nil)
	require.NoError(t, err)
	// sign appends a leaf and signs the checkpoint that follows prev.
	sign := func(leaf byte, prev *checkpoint.Payload, prevPeaks [][]byte) ([]byte, checkpoint.Payload, [][]byte) {
		_, err := tree.AppendLeafValue(bytes.Repeat([]byte{leaf}, 32))
		require.NoError(t, err)
		root, err := tree.Root()
		require.NoError(t, err)
		peaks, err := tree.PeakHashesAt(tree.Size())
		require.NoError(t, err)
		payload := checkpoint.Payload{LogID: "continuity-log", KeyID: signer.KeyID(), MMRSize: tree.Size(),
			Root: hex.EncodeToString(root), Timestamp: time.Date(2026, 8, 27, 0, 0, 0, 0, time.UTC)}
		var proof *mmr.ConsistencyProof
		if prev != nil {
			payload.PrevSize, payload.PrevRoot = prev.MMRSize, prev.Root
			consistency, err := tree.ConsistencyProof(prev.MMRSize, tree.Size())
			require.NoError(t, err)
			proof = &consistency
		}
		body, err := payload.CanonicalJSON()
		require.NoError(t, err)
		out, err := signer.SignCheckpoint(t.Context(), body, peaks, prevPeaks, proof)
		require.NoError(t, err)
		return out, payload, peaks
	}
	first, firstPayload, firstPeaks := sign(1, nil, nil)
	grown, _, _ := sign(2, &firstPayload, firstPeaks)

	read := func(statement []byte, value func(digest []byte) any) Continuity {
		record, err := checkpoint.ParseRecord(statement)
		require.NoError(t, err)
		entry, err := record.EntryHash()
		require.NoError(t, err)
		digest, err := signedDigest(statement)
		require.NoError(t, err)
		var claim any
		if value != nil {
			claim = value(digest[:])
		}
		receipt := Receipt{Bytes: signedReceiptWith(t, entry, logPrivate, claim), EntryHash: hex.EncodeToString(entry),
			EntryHashScheme: EntryHashSchemeCheckpointDigest, TreeSize: 1}
		// Every one of these Receipts still verifies.
		require.NoError(t, verifier.Verify(statement, receipt))
		got, err := verifier.Continuity(statement, receipt)
		require.NoError(t, err)
		return got
	}
	status := func(s uint64) func([]byte) any {
		return func(d []byte) any { return []any{s, d} }
	}

	require.Equal(t, ContinuityChecked, read(grown, status(1)))
	require.Equal(t, ContinuityNotAsserted, read(grown, nil), "registered only")
	require.Equal(t, ContinuityFirstCheckpoint, read(first, status(0)))
	require.Equal(t, ContinuityChecked, read(first, status(1)))
	require.Equal(t, ContinuityNotAsserted, read(first, nil))
	require.Equal(t, ContinuityNotAsserted, read(grown, status(0)), "status 0 for a grown log")
	require.Equal(t, ContinuityNotAsserted, read(grown, status(2)))
	require.Equal(t, ContinuityNotAsserted, read(grown, func([]byte) any { return []any{uint64(1), make([]byte, 32)} }), "another checkpoint")
	require.Equal(t, ContinuityNotAsserted, read(grown, func([]byte) any { return "yes" }))

	// A claim in the unsigned header is nobody's assertion.
	record, err := checkpoint.ParseRecord(grown)
	require.NoError(t, err)
	entry, err := record.EntryHash()
	require.NoError(t, err)
	digest, err := signedDigest(grown)
	require.NoError(t, err)
	var tag cbor.Tag
	require.NoError(t, cbor.Unmarshal(signedReceipt(t, entry, logPrivate), &tag))
	tag.Content.([]any)[1].(map[any]any)[ContinuityLabel] = []any{uint64(1), digest[:]}
	unsigned, err := cbor.Marshal(tag)
	require.NoError(t, err)
	receipt := Receipt{Bytes: unsigned, EntryHash: hex.EncodeToString(entry), EntryHashScheme: EntryHashSchemeCheckpointDigest, TreeSize: 1}
	require.NoError(t, verifier.Verify(grown, receipt))
	got, err := verifier.Continuity(grown, receipt)
	require.NoError(t, err)
	require.Equal(t, ContinuityNotAsserted, got, "unprotected claim")

	// A Receipt of a service other than the pinned one is an error, never
	// "checked".
	_, otherPrivate, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	receipt.Bytes = signedReceiptWith(t, entry, otherPrivate, []any{uint64(1), digest[:]})
	got, err = verifier.Continuity(grown, receipt)
	require.Error(t, err)
	require.Equal(t, ContinuityNotAsserted, got)

	bad := Receipt{Bytes: []byte{1}, EntryHashScheme: EntryHashSchemeCheckpointDigest}
	_, err = verifier.Continuity(grown, bad)
	require.Error(t, err)
}

// signedDigest is the digest CountReceipts takes from the verified statement.
func TestSignedDigestMatchesVerifyWire02(t *testing.T) {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	signer, err := checkpoint.NewEd25519Signer(private)
	require.NoError(t, err)
	root := bytes.Repeat([]byte{1}, 32)
	payload, err := (checkpoint.Payload{LogID: "digest-log", KeyID: signer.KeyID(), MMRSize: 1, Root: fmt.Sprintf("%x", root),
		Timestamp: time.Date(2026, 8, 27, 0, 0, 0, 0, time.UTC)}).CanonicalJSON()
	require.NoError(t, err)
	statement, err := signer.SignCheckpoint(t.Context(), payload, [][]byte{root}, nil, nil)
	require.NoError(t, err)
	decoded, err := checkpoint.VerifyWire02(statement, private.Public().(ed25519.PublicKey))
	require.NoError(t, err)
	digest, err := signedDigest(statement)
	require.NoError(t, err)
	require.Equal(t, decoded.Digest, digest)
}
