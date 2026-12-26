// SPDX-License-Identifier: Apache-2.0

package mmr

import (
	"crypto/sha256"
	"encoding/hex"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// The MMR profile -01 Appendix A leaf: entry-digest SHA-256("content-1") at
// index 0 with empty ts-leaf-data (mmr-profile-01-vectors, appendix_a[0]).
const (
	appendixAEntry = "1ef0ae7bbe4ce6c99ab744fe8c27582178d69c660538ef6a4b201cf5a944e17a"
	appendixALeaf0 = "60221d6ea9c3744053e7d4d82925dfef8c95e2dc23b89a19000b83a020a34823"
)

func cll02Leaf(entry []byte) []byte {
	leaf := sha256.Sum256(append([]byte{0}, entry...))
	return leaf[:]
}

func TestDefaultAppendWritesProfile01Leaf(t *testing.T) {
	require.Equal(t, LeafFormatMMR01, DefaultLeafFormat)
	tree, err := New(nil)
	require.NoError(t, err)
	require.Equal(t, LeafFormatMMR01, tree.LeafFormat())
	_, err = tree.Append(mustHex(t, appendixAEntry))
	require.NoError(t, err)
	require.Equal(t, appendixALeaf0, hex.EncodeToString(tree.Nodes()[0]))

	// The zero Tree appends the default leaf too.
	var zero Tree
	_, err = zero.Append(mustHex(t, appendixAEntry))
	require.NoError(t, err)
	require.Equal(t, appendixALeaf0, hex.EncodeToString(zero.Nodes()[0]))
}

func TestLeafFormatLeafValues(t *testing.T) {
	entry := mustHex(t, appendixAEntry)
	// Every leaf of a default tree is LeafValue at the node index it occupies.
	tree, err := New(nil)
	require.NoError(t, err)
	for range 5 {
		index := tree.Size()
		_, err := tree.Append(entry)
		require.NoError(t, err)
		want, err := LeafValue(index, nil, entry)
		require.NoError(t, err)
		require.Equal(t, want, tree.Nodes()[index])
	}

	legacy, err := NewWithLeafFormat(nil, LeafFormatCLL02)
	require.NoError(t, err)
	require.Equal(t, LeafFormatCLL02, legacy.LeafFormat())
	_, err = legacy.Append(entry)
	require.NoError(t, err)
	require.Equal(t, cll02Leaf(entry), legacy.Nodes()[0])

	_, err = LeafFormat("cll-03").Leaf(0, entry)
	require.Error(t, err)
	_, err = LeafFormatMMR01.Leaf(0, entry[:31])
	require.Error(t, err)
	_, err = NewWithLeafFormat(nil, LeafFormat("cll-03"))
	require.Error(t, err)
}

func TestDetectLeafFormat(t *testing.T) {
	entry := mustHex(t, appendixAEntry)
	format, err := DetectLeafFormat(mustHex(t, appendixALeaf0), entry)
	require.NoError(t, err)
	require.Equal(t, LeafFormatMMR01, format)

	format, err = DetectLeafFormat(cll02Leaf(entry), entry)
	require.NoError(t, err)
	require.Equal(t, LeafFormatCLL02, format)

	// The -01 leaf at any index but 0 is not a leaf 0.
	at7, err := LeafValue(7, nil, entry)
	require.NoError(t, err)
	_, err = DetectLeafFormat(at7, entry)
	require.Error(t, err)
	_, err = DetectLeafFormat(entry, entry)
	require.Error(t, err)
	_, err = DetectLeafFormat(mustHex(t, appendixALeaf0)[:31], entry)
	require.Error(t, err)
}

// Proofs verify under the format their log was written in and fail under the
// other. A verify call naming no format checks cll-02, so a -01 proof verifies
// only when the format is named.
func TestVerifyUsesTheLeafFormat(t *testing.T) {
	const leaves = 7
	bodies := make([][]byte, leaves)
	for index := range bodies {
		body := sha256.Sum256([]byte{byte(index)})
		bodies[index] = body[:]
	}
	for _, written := range []LeafFormat{LeafFormatMMR01, LeafFormatCLL02} {
		other := LeafFormatCLL02
		if written == LeafFormatCLL02 {
			other = LeafFormatMMR01
		}
		tree, err := NewWithLeafFormat(nil, written)
		require.NoError(t, err)
		for _, body := range bodies {
			_, err := tree.Append(body)
			require.NoError(t, err)
		}
		size := tree.Size()
		root, err := tree.Root()
		require.NoError(t, err)

		for index := range uint64(leaves) {
			proof, err := tree.InclusionProof(index, size)
			require.NoError(t, err)
			require.True(t, VerifyInclusionWithLeafFormat(written, root, size, index, bodies[index], proof), "%s leaf %d", written, index)
			require.False(t, VerifyInclusionWithLeafFormat(other, root, size, index, bodies[index], proof), "%s leaf %d under %s", written, index, other)
		}
		proof, err := tree.RangeProof(1, 5, size)
		require.NoError(t, err)
		require.True(t, VerifyRangeWithLeafFormat(written, root, size, 1, 5, bodies[1:6], proof))
		require.False(t, VerifyRangeWithLeafFormat(other, root, size, 1, 5, bodies[1:6], proof))

		inclusion, err := tree.InclusionProof(0, size)
		require.NoError(t, err)
		require.False(t, VerifyInclusionWithLeafFormat(LeafFormat("cll-03"), root, size, 0, bodies[0], inclusion))
		require.False(t, VerifyRangeWithLeafFormat(LeafFormat("cll-03"), root, size, 1, 5, bodies[1:6], proof))
	}
}

func TestRebuildFileNodeStoreUsesTheLeafFormat(t *testing.T) {
	bodies := [][]byte{leafBody(1), leafBody(2), leafBody(3)}
	for _, format := range []LeafFormat{LeafFormatMMR01, LeafFormatCLL02} {
		tree, err := NewWithLeafFormat(nil, format)
		require.NoError(t, err)
		for _, body := range bodies {
			_, err := tree.Append(body)
			require.NoError(t, err)
		}
		path := filepath.Join(t.TempDir(), "nodes.bin")
		var store *FileNodeStore
		if format == DefaultLeafFormat {
			store, err = RebuildFileNodeStoreFromLeaves(path, bodies)
		} else {
			store, err = RebuildFileNodeStoreFromLeavesWithLeafFormat(path, bodies, format)
		}
		require.NoError(t, err)
		nodes, err := store.Nodes()
		require.NoError(t, err)
		require.NoError(t, store.Close())
		require.Equal(t, tree.Nodes(), nodes, "%s", format)
	}
	_, err := RebuildFileNodeStoreFromLeavesWithLeafFormat(filepath.Join(t.TempDir(), "n.bin"), bodies, LeafFormat("cll-03"))
	require.Error(t, err)
}

// No verify call assumes a leaf format: the zero value is refused, even for a
// proof that holds under either format.
func TestVerifyNamingNoLeafFormatIsRefused(t *testing.T) {
	for _, written := range []LeafFormat{LeafFormatMMR01, LeafFormatCLL02} {
		tree, err := NewWithLeafFormat(nil, written)
		require.NoError(t, err)
		var bodies [][]byte
		for i := range 4 {
			body := sha256.Sum256([]byte{byte(i)})
			bodies = append(bodies, body[:])
			_, err := tree.Append(body[:])
			require.NoError(t, err)
		}
		size := tree.Size()
		root := newRootOf(t, tree)
		inclusion, err := tree.InclusionProof(1, size)
		require.NoError(t, err)
		ranged, err := tree.RangeProof(0, 3, size)
		require.NoError(t, err)
		identity := hex.EncodeToString(bodies[1])
		require.True(t, VerifyInclusionWithLeafFormat(written, root, size, 1, bodies[1], inclusion))
		require.False(t, VerifyInclusionWithLeafFormat("", root, size, 1, bodies[1], inclusion))
		require.False(t, VerifyInclusionWith(SHA256, "", root, size, 1, bodies[1], inclusion))
		require.False(t, VerifyRangeWithLeafFormat("", root, size, 0, 3, bodies, ranged))
		require.False(t, VerifyRangeWith(SHA256, "", root, size, 0, 3, bodies, ranged))
		require.False(t, VerifyHexInclusionWithLeafFormat("", root, size, 1, identity, inclusion))
		require.False(t, VerifyHexInclusionWith(SHA256, "", root, size, 1, identity, inclusion))
	}
}
