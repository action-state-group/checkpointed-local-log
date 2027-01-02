package witness

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"testing"

	"github.com/action-state-group/checkpointed-local-log/go/checkpoint"
	"github.com/stretchr/testify/require"
)

// testdata/receipt-vectors.json is a pinned copy of
// checkpoint-conformance-vectors/receipt-vectors.json at the repository root,
// the receipts agent-action-capsule's VerifyCOSEReceipt accepts and refuses.
type receiptVectors struct {
	CheckpointCOSE string `json:"checkpoint_cose_b64"`
	EntryHash      string `json:"entry_hash_hex"`
	AuthorityKey   string `json:"authority_public_key_hex"`
	Cases          []struct {
		Name      string `json:"name"`
		Accept    bool   `json:"accept"`
		TreeSize  int64  `json:"tree_size"`
		LeafIndex int64  `json:"leaf_index"`
		Receipt   string `json:"receipt_b64"`
	} `json:"cases"`
}

func TestPinnedReceiptVectorsMatchRepository(t *testing.T) {
	root, err := os.ReadFile("../../checkpoint-conformance-vectors/receipt-vectors.json")
	if errors.Is(err, fs.ErrNotExist) {
		t.Skip("not in a repository checkout")
	}
	require.NoError(t, err)
	pinned, err := os.ReadFile("testdata/receipt-vectors.json")
	require.NoError(t, err)
	require.True(t, bytes.Equal(root, pinned), "copy checkpoint-conformance-vectors/receipt-vectors.json to testdata")
}

func TestReceiptVerifierDecidesEveryReceiptVector(t *testing.T) {
	data, err := os.ReadFile("testdata/receipt-vectors.json")
	require.NoError(t, err)
	var v receiptVectors
	require.NoError(t, json.Unmarshal(data, &v))
	require.NotEmpty(t, v.Cases)
	statement, err := base64.StdEncoding.DecodeString(v.CheckpointCOSE)
	require.NoError(t, err)
	key, err := hex.DecodeString(v.AuthorityKey)
	require.NoError(t, err)
	verifier, err := NewReceiptVerifier(key)
	require.NoError(t, err)
	for _, c := range v.Cases {
		raw, err := base64.StdEncoding.DecodeString(c.Receipt)
		require.NoError(t, err, c.Name)
		receipt := Receipt{Bytes: raw, EntryHash: v.EntryHash, EntryHashScheme: EntryHashSchemeCheckpointDigest, TreeSize: c.TreeSize, LeafIndex: c.LeafIndex}
		err = verifier.Verify(statement, receipt)
		require.Equal(t, c.Accept, err == nil, "%s: %v", c.Name, err)
		if c.Accept {
			// The stored position must be the one the verified proof carries.
			receipt.TreeSize++
			require.Error(t, verifier.Verify(statement, receipt), c.Name)
		}
	}
}

// A stored scrapi+ record names the statement the service logged.
func TestStoredSCRAPIRecordVector(t *testing.T) {
	data, err := os.ReadFile("testdata/receipt-vectors.json")
	require.NoError(t, err)
	var v struct {
		CheckpointCOSE string `json:"checkpoint_cose_b64"`
		AuthorityKey   string `json:"authority_public_key_hex"`
		Record         struct {
			EntryHash string `json:"entry_hash"`
			Receipt   string `json:"receipt_b64"`
		} `json:"stored_scrapi_record"`
	}
	require.NoError(t, json.Unmarshal(data, &v))
	statement, err := base64.StdEncoding.DecodeString(v.CheckpointCOSE)
	require.NoError(t, err)
	logged, err := checkpoint.EntryStatement(statement)
	require.NoError(t, err)
	entry := sha256.Sum256(logged)
	require.Equal(t, v.Record.EntryHash, hex.EncodeToString(entry[:]))
	raw, err := base64.StdEncoding.DecodeString(v.Record.Receipt)
	require.NoError(t, err)
	index, size, err := scrapiReceiptPosition(raw)
	require.NoError(t, err)
	require.Equal(t, []int64{0, 1}, []int64{index, size})
	key, err := hex.DecodeString(v.AuthorityKey)
	require.NoError(t, err)
	verifier, err := NewReceiptVerifier(key)
	require.NoError(t, err)
	// The record is not a checkpoint-digest receipt, and is not taken for one.
	require.Error(t, verifier.Verify(statement, Receipt{Bytes: raw, EntryHash: v.Record.EntryHash, EntryHashScheme: EntryHashSchemeCheckpointDigest, LeafIndex: index, TreeSize: size}))
	decoded, err := decodeReceipt(raw)
	require.NoError(t, err)
	root, ok := rootFromProof(entry[:], decoded.proofs[0].index, decoded.proofs[0].size, decoded.proofs[0].path)
	require.True(t, ok)
	require.True(t, ed25519.Verify(key, sigStructure(decoded.protected, root), decoded.signature))
}

// scrapiReceiptPosition refuses every receipt vector ReceiptVerifier refuses
// for its shape and returns the position of every accepted one. It has no
// witness key, so the vectors refused only for what the key decides pass it:
// the signature, and an ES256 alg under an Ed25519 key.
func TestSCRAPIReceiptPositionDecidesEveryReceiptVector(t *testing.T) {
	data, err := os.ReadFile("testdata/receipt-vectors.json")
	require.NoError(t, err)
	var v receiptVectors
	require.NoError(t, json.Unmarshal(data, &v))
	keyOnly := map[string]bool{"neg-wrong-key": true, "neg-other-entry": true, "neg-alg-es256-under-ed25519-key": true, "neg-alg-19-wrong-key": true, "neg-alg-19-bad-signature": true}
	for _, c := range v.Cases {
		raw, err := base64.StdEncoding.DecodeString(c.Receipt)
		require.NoError(t, err, c.Name)
		index, size, err := scrapiReceiptPosition(raw)
		if !c.Accept && !keyOnly[c.Name] {
			require.Error(t, err, c.Name)
			continue
		}
		require.NoError(t, err, c.Name)
		require.Equal(t, c.TreeSize, size, c.Name)
		require.Equal(t, c.LeafIndex, index, c.Name)
	}
}
