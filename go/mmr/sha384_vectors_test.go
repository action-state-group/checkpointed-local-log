package mmr

import (
	"bytes"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	dtmmr "github.com/datatrails/go-datatrails-merklelog/mmr"
	"github.com/stretchr/testify/require"
)

// The MMR_SHA384 vectors of ../mmr-sha384-vectors/vectors.json: the log
// sha384-mmr39 rebuilt with a SHA-384 Tree and every recorded byte compared.
type sha384Vectors struct {
	Log struct {
		Entries []string `json:"entries"`
		Leaves  []struct {
			EntryDigest string `json:"entry_digest"`
			LeafValue   string `json:"leaf_value"`
		} `json:"leaves"`
		Nodes       []string `json:"nodes"`
		MMRSize     uint64   `json:"mmr_size"`
		Accumulator []string `json:"accumulator"`
		Commitment  string   `json:"commitment"`
		Inclusion   []struct {
			Index   uint64   `json:"index"`
			Path    []string `json:"inclusion_path"`
			Content string   `json:"inclusion_proof_content"`
		} `json:"inclusion"`
		Consistency []struct {
			Size1        uint64   `json:"tree_size_1"`
			Accumulator1 []string `json:"accumulator_1"`
		} `json:"consistency"`
	} `json:"log"`
	Negatives []struct {
		ID          string   `json:"id"`
		Index       uint64   `json:"index"`
		EntryDigest string   `json:"entry_digest"`
		LeafValue   string   `json:"leaf_value"`
		Accumulator []string `json:"trusted_accumulator"`
	} `json:"negatives"`
}

func unhexAll(t *testing.T, in []string) [][]byte {
	t.Helper()
	out := make([][]byte, len(in))
	for i, s := range in {
		b, err := hex.DecodeString(s)
		require.NoError(t, err)
		out[i] = b
	}
	return out
}

func loadSHA384Vectors(t *testing.T) sha384Vectors {
	t.Helper()
	raw, err := os.ReadFile("../../mmr-sha384-vectors/vectors.json")
	require.NoError(t, err)
	var v sha384Vectors
	require.NoError(t, json.Unmarshal(raw, &v))
	return v
}

func TestSHA384TreeMatchesTheVectors(t *testing.T) {
	v := loadSHA384Vectors(t).Log
	tree, err := NewWithHash(SHA384, nil)
	require.NoError(t, err)
	for n, entry := range v.Entries {
		raw, err := hex.DecodeString(entry)
		require.NoError(t, err)
		digest := sha512.Sum384(raw)
		require.Equal(t, v.Leaves[n].EntryDigest, hex.EncodeToString(digest[:]))
		_, err = tree.Append(digest[:])
		require.NoError(t, err)
	}
	require.Equal(t, v.MMRSize, tree.Size())
	nodes := tree.Nodes()
	require.Len(t, nodes, len(v.Nodes))
	for n, node := range nodes {
		require.Equal(t, v.Nodes[n], hex.EncodeToString(node), "node %d", n)
		require.Len(t, node, 48)
	}
	peaks, err := tree.PeakHashesAt(tree.Size())
	require.NoError(t, err)
	require.Equal(t, unhexAll(t, v.Accumulator), peaks)
	require.Equal(t, v.Commitment, hex.EncodeToString(bytes.Join(peaks, nil)))

	// A restored tree is the same tree.
	restored, err := NewWithHash(SHA384, nodes)
	require.NoError(t, err)
	root, err := tree.Root()
	require.NoError(t, err)
	restoredRoot, err := restored.Root()
	require.NoError(t, err)
	require.Equal(t, root, restoredRoot)
	require.Equal(t, root, RootFromPeaksWith(SHA384, peaks))
	_, err = New(nodes)
	require.ErrorContains(t, err, "48", "a SHA-256 tree refuses 48-byte nodes")
}

func TestSHA384InclusionMatchesTheVectors(t *testing.T) {
	v := loadSHA384Vectors(t).Log
	for n, inc := range v.Inclusion {
		// index is the leaf's node index.
		require.Equal(t, uint64(dtmmr.MMRIndex(uint64(n))), inc.Index)
		leaf, err := LeafValueWith(SHA384, inc.Index, nil, mustDecode(t, v.Leaves[n].EntryDigest))
		require.NoError(t, err)
		require.Equal(t, v.Leaves[n].LeafValue, hex.EncodeToString(leaf))
		path := unhexAll(t, inc.Path)
		peak, err := IncludedPeakWith(SHA384, inc.Index, leaf, path)
		require.NoError(t, err)
		require.Contains(t, v.Accumulator, hex.EncodeToString(peak))
		content, err := EncodeInclusionProofWith(SHA384, inc.Index, path, nil)
		require.NoError(t, err)
		require.Equal(t, inc.Content, hex.EncodeToString(content))
		_, _, _, err = DecodeInclusionProofWith(SHA384, content)
		require.NoError(t, err)
		if len(path) > 0 {
			_, _, _, err = DecodeInclusionProof(content)
			require.ErrorContains(t, err, "sha256", "a SHA-256 reader refuses 48-byte elements")
		}
	}
}

func TestSHA384ConsistencyAndInclusionProofsVerify(t *testing.T) {
	v := loadSHA384Vectors(t).Log
	nodes := make([][]byte, len(v.Nodes))
	for n, s := range v.Nodes {
		nodes[n] = mustDecode(t, s)
	}
	tree, err := NewWithHash(SHA384, nodes)
	require.NoError(t, err)
	newRoot, err := tree.Root()
	require.NoError(t, err)
	for _, c := range v.Consistency {
		proof, err := tree.ConsistencyProofAt(c.Size1, v.MMRSize)
		require.NoError(t, err)
		require.Equal(t, unhexAll(t, c.Accumulator1), proof.OldPeaks)
		oldRoot := RootFromPeaksWith(SHA384, proof.OldPeaks)
		require.True(t, VerifyConsistencyWith(SHA384, oldRoot, newRoot, proof), "size %d", c.Size1)
		require.False(t, VerifyConsistency(oldRoot, newRoot, proof), "a SHA-256 check refuses 48-byte values")
		proof.Witness = nil
		require.False(t, VerifyConsistencyWith(SHA384, oldRoot, newRoot, proof))
	}
	for index, entry := range v.Entries {
		raw := mustDecode(t, entry)
		digest := sha512.Sum384(raw)
		proof, err := tree.InclusionProofAt(uint64(index), v.MMRSize)
		require.NoError(t, err)
		require.True(t, VerifyInclusionWith(SHA384, LeafFormatMMR01, newRootOf(t, tree), v.MMRSize, uint64(index), digest[:], proof), "leaf %d", index)
		// An MMR_SHA384 log has no cll-02 leaf.
		require.False(t, VerifyInclusionWith(SHA384, LeafFormatCLL02, newRootOf(t, tree), v.MMRSize, uint64(index), digest[:], proof))
		other := append([]byte(nil), digest[:]...)
		other[0] ^= 1
		require.False(t, VerifyInclusionWith(SHA384, LeafFormatMMR01, newRootOf(t, tree), v.MMRSize, uint64(index), other, proof))
		require.False(t, VerifyInclusionWith(SHA384, LeafFormatMMR01, newRootOf(t, tree), v.MMRSize, uint64(index)+1, digest[:], proof))
	}
	bodies := make([][]byte, 0, len(v.Entries))
	for _, entry := range v.Entries[2:7] {
		digest := sha512.Sum384(mustDecode(t, entry))
		bodies = append(bodies, digest[:])
	}
	rangeProof, err := tree.RangeProofAt(2, 6, v.MMRSize)
	require.NoError(t, err)
	require.True(t, VerifyRangeWith(SHA384, LeafFormatMMR01, newRootOf(t, tree), v.MMRSize, 2, 6, bodies, rangeProof))
	require.False(t, VerifyRangeWithLeafFormat(LeafFormatCLL02, newRootOf(t, tree), v.MMRSize, 2, 6, bodies, rangeProof))
}

func TestSHA384TreeRefusesOtherWidths(t *testing.T) {
	tree, err := NewWithHash(SHA384, nil)
	require.NoError(t, err)
	_, err = tree.Append(make([]byte, 32))
	require.ErrorContains(t, err, "48 bytes (sha384)")
	_, err = tree.AppendLeafValue(make([]byte, 32))
	require.ErrorContains(t, err, "48 bytes (sha384)")
	_, err = tree.Append(make([]byte, 48))
	require.NoError(t, err)
	_, err = CommitmentObjectWith(SHA384, [][]byte{make([]byte, 32)})
	require.ErrorContains(t, err, "sha384")
	sha256Tree, err := New(nil)
	require.NoError(t, err)
	_, err = sha256Tree.Append(make([]byte, 48))
	require.ErrorContains(t, err, "32 bytes (sha256)")
	_, err = NewWithHash(Hash{}, nil)
	require.Error(t, err)
	_, err = ParseHash("sha512")
	require.Error(t, err)
}

func mustDecode(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	require.NoError(t, err)
	return b
}

func newRootOf(t *testing.T, tree *Tree) []byte {
	t.Helper()
	root, err := tree.Root()
	require.NoError(t, err)
	return root
}

// A zero Tree is the SHA-256 tree it always was.
func TestZeroTreeIsSHA256(t *testing.T) {
	var tree Tree
	_, err := tree.Append(bytes.Repeat([]byte{1}, 32))
	require.NoError(t, err)
	root, err := tree.Root()
	require.NoError(t, err)
	require.Len(t, root, 32)
	require.Equal(t, SHA256, tree.Hash())
	_, err = tree.Append(bytes.Repeat([]byte{1}, 48))
	require.Error(t, err)
}

// Leaf 20 of 21 is a peak by itself (node 38): its proof has no path, so only
// computing the leaf value from the entry and the index refuses a wrong one.
func TestSHA384AnEmptyPathDoesNotTakeASuppliedLeafValue(t *testing.T) {
	v := loadSHA384Vectors(t)
	seen := 0
	for _, c := range v.Negatives {
		if c.EntryDigest == "" {
			continue
		}
		seen++
		supplied, err := IncludedPeakWith(SHA384, c.Index, mustDecode(t, c.LeafValue), nil)
		require.NoError(t, err)
		require.Contains(t, c.Accumulator, hex.EncodeToString(supplied), c.ID)
		leaf, err := LeafValueWith(SHA384, c.Index, nil, mustDecode(t, c.EntryDigest))
		require.NoError(t, err)
		peak, err := IncludedPeakWith(SHA384, c.Index, leaf, nil)
		require.NoError(t, err)
		require.NotContains(t, c.Accumulator, hex.EncodeToString(peak), c.ID)
	}
	require.Equal(t, 2, seen)

	tree, err := NewWithHash(SHA384, unhexAll(t, v.Log.Nodes))
	require.NoError(t, err)
	root, err := tree.Root()
	require.NoError(t, err)
	proof, err := tree.InclusionProof(20, v.Log.MMRSize)
	require.NoError(t, err)
	require.Empty(t, proof.Witness)
	verify := func(index uint64, value string) bool {
		claimed := proof
		claimed.LeafIndex = index
		return VerifyInclusionWith(SHA384, LeafFormatMMR01, root, v.Log.MMRSize, index, mustDecode(t, value), claimed)
	}
	entry := v.Log.Leaves[20].EntryDigest
	require.True(t, verify(20, entry))
	require.False(t, verify(20, v.Log.Leaves[20].LeafValue))
	for index := uint64(0); index < 20; index++ {
		require.False(t, verify(index, entry), "index %d", index)
	}
}
