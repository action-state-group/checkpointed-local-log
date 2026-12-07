package mmr

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"testing"

	"github.com/fxamacker/cbor/v2"
	"github.com/stretchr/testify/require"
)

// testdata/mmr01_vectors.json is a pinned copy of
// mmr-profile-01-vectors/vectors.json at the repository root. Every log is
// rebuilt with Tree.AppendLeafValue over LeafValue and every recorded byte is
// compared, as python/tests/checkpoint/test_mmr01_vectors.py does.
type mmr01Leaf struct {
	Leaf        uint64 `json:"leaf"`
	Index       uint64 `json:"index"`
	TSLeafData  string `json:"ts_leaf_data"`
	EntryDigest string `json:"entry_digest"`
	LeafValue   string `json:"leaf_value"`
}

type mmr01Log struct {
	Name        string      `json:"name"`
	Leaves      []mmr01Leaf `json:"leaves"`
	Nodes       []string    `json:"nodes"`
	MMRSize     uint64      `json:"mmr_size"`
	LeafCount   uint64      `json:"leaf_count"`
	Peaks       []uint64    `json:"peaks"`
	Accumulator []string    `json:"accumulator"`
	Commitment  string      `json:"commitment"`
	Root        *string     `json:"root"`
	Inclusion   []struct {
		Index                 uint64   `json:"index"`
		InclusionPath         []string `json:"inclusion_path"`
		Peak                  string   `json:"peak"`
		PeakIndex             uint64   `json:"peak_index"`
		InclusionProofContent string   `json:"inclusion_proof_content"`
		InclusionProof        string   `json:"inclusion_proof"`
	} `json:"inclusion"`
	Consistency []struct {
		TreeSize1               uint64     `json:"tree_size_1"`
		TreeSize2               uint64     `json:"tree_size_2"`
		Accumulator1            []string   `json:"accumulator_1"`
		ConsistencyPaths        [][]string `json:"consistency_paths"`
		RightPeaks              []string   `json:"right_peaks"`
		ConsistencyProofContent string     `json:"consistency_proof_content"`
		ConsistencyProof        string     `json:"consistency_proof"`
	} `json:"consistency"`
}

type mmr01Vectors struct {
	AppendixA []struct {
		Index       uint64 `json:"index"`
		TSLeafData  string `json:"ts_leaf_data"`
		EntryDigest string `json:"entry_digest"`
		LeafValue   string `json:"leaf_value"`
	} `json:"appendix_a"`
	Logs []mmr01Log `json:"logs"`
}

func loadMMR01(t *testing.T) mmr01Vectors {
	t.Helper()
	contents, err := os.ReadFile("testdata/mmr01_vectors.json")
	require.NoError(t, err)
	var v mmr01Vectors
	require.NoError(t, json.Unmarshal(contents, &v))
	require.NotEmpty(t, v.AppendixA)
	require.NotEmpty(t, v.Logs)
	return v
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	require.NoError(t, err)
	return b
}

func unhexList(t *testing.T, values []string) [][]byte {
	t.Helper()
	out := make([][]byte, len(values))
	for i, value := range values {
		out[i] = unhex(t, value)
	}
	return out
}

func buildMMR01(t *testing.T, log mmr01Log) *Tree {
	t.Helper()
	tree, err := New(nil)
	require.NoError(t, err)
	for _, leaf := range log.Leaves {
		index := tree.Size()
		require.Equal(t, leaf.Index, index, log.Name)
		value, err := LeafValue(index, unhex(t, leaf.TSLeafData), unhex(t, leaf.EntryDigest))
		require.NoError(t, err)
		require.Equal(t, leaf.LeafValue, hex.EncodeToString(value), log.Name)
		_, err = tree.AppendLeafValue(value)
		require.NoError(t, err)
	}
	return tree
}

// detCBOR is the deterministic encoding the vectors' CBOR fields use.
func detCBOR(t *testing.T, value any) []byte {
	t.Helper()
	mode, err := cbor.CoreDetEncOptions().EncMode()
	require.NoError(t, err)
	encoded, err := mode.Marshal(value)
	require.NoError(t, err)
	return encoded
}

func TestMMR01AppendixALeafValues(t *testing.T) {
	for _, c := range loadMMR01(t).AppendixA {
		got, err := LeafValue(c.Index, unhex(t, c.TSLeafData), unhex(t, c.EntryDigest))
		require.NoError(t, err)
		require.Equal(t, c.LeafValue, hex.EncodeToString(got), "index %d ts %q", c.Index, c.TSLeafData)
	}
}

func TestMMR01LogNodesPeaksAndAccumulator(t *testing.T) {
	for _, log := range loadMMR01(t).Logs {
		tree := buildMMR01(t, log)
		size := tree.Size()
		require.Equal(t, log.MMRSize, size, log.Name)
		require.Equal(t, log.Nodes, hexList(tree.Nodes()), log.Name)
		require.Equal(t, log.Peaks, append([]uint64{}, peakPositions(size)...), log.Name)
		acc, err := tree.PeakHashesAt(size)
		require.NoError(t, err)
		require.Equal(t, log.Accumulator, hexList(acc), log.Name)
		require.Equal(t, log.Commitment, hex.EncodeToString(bytes.Join(acc, nil)), log.Name)
		var leaves uint64
		if size > 0 {
			var ok bool
			leaves, ok = LeafCount(size)
			require.True(t, ok)
		}
		require.Equal(t, log.LeafCount, leaves, log.Name)
		if log.Root != nil {
			require.Len(t, acc, 1, log.Name)
			require.Equal(t, *log.Root, hex.EncodeToString(acc[0]), log.Name)
		}
	}
}

func TestMMR01InclusionPathsCBORAndPeaks(t *testing.T) {
	checked := 0
	for _, log := range loadMMR01(t).Logs {
		if len(log.Inclusion) == 0 {
			continue
		}
		tree := buildMMR01(t, log)
		byIndex := map[uint64]mmr01Leaf{}
		for _, leaf := range log.Leaves {
			byIndex[leaf.Index] = leaf
		}
		for _, want := range log.Inclusion {
			leaf, ok := byIndex[want.Index]
			require.True(t, ok, log.Name)
			proof, err := tree.InclusionProofAt(leaf.Leaf, log.MMRSize)
			require.NoError(t, err)
			require.Equal(t, want.InclusionPath, hexList(proof.Witness), log.Name)
			path := unhexList(t, want.InclusionPath)
			ts := unhex(t, leaf.TSLeafData)
			content, err := EncodeInclusionProof(want.Index, path, ts)
			require.NoError(t, err)
			require.Equal(t, want.InclusionProofContent, hex.EncodeToString(content), log.Name)
			require.Equal(t, want.InclusionProof, hex.EncodeToString(detCBOR(t, content)), log.Name)
			index, gotPath, gotTS, err := DecodeInclusionProof(content)
			require.NoError(t, err)
			require.Equal(t, want.Index, index)
			require.Equal(t, want.InclusionPath, hexList(gotPath))
			require.Equal(t, leaf.TSLeafData, hex.EncodeToString(gotTS))
			peak, err := IncludedPeak(want.Index, unhex(t, leaf.LeafValue), path)
			require.NoError(t, err)
			require.Equal(t, want.Peak, hex.EncodeToString(peak), log.Name)
			require.Equal(t, tree.Nodes()[want.PeakIndex], peak, log.Name)
			checked++
		}
	}
	require.Positive(t, checked)
}

func TestMMR01ConsistencyPathsAndRightPeaks(t *testing.T) {
	checked := 0
	for _, log := range loadMMR01(t).Logs {
		if len(log.Consistency) == 0 {
			continue
		}
		tree := buildMMR01(t, log)
		for _, want := range log.Consistency {
			name := fmt.Sprintf("%s %d->%d", log.Name, want.TreeSize1, want.TreeSize2)
			proof, err := tree.ConsistencyProof(want.TreeSize1, want.TreeSize2)
			require.NoError(t, err)
			require.Equal(t, want.Accumulator1, hexList(proof.OldPeaks), name)
			paths := make([][]string, len(proof.Witness))
			for i, w := range proof.Witness {
				paths[i] = hexList(w)
			}
			require.Equal(t, want.ConsistencyPaths, paths, name)
			right := proof.NewPeaks[len(proof.NewPeaks)-len(want.RightPeaks):]
			require.Equal(t, want.RightPeaks, hexList(right), name)
			content := detCBOR(t, []any{want.TreeSize1, want.TreeSize2, proof.Witness, right})
			require.Equal(t, want.ConsistencyProofContent, hex.EncodeToString(content), name)
			require.Equal(t, want.ConsistencyProof, hex.EncodeToString(detCBOR(t, content)), name)
			// Each origin peak reaches a target peak along its consistency path.
			for i, peakIndex := range peakPositions(want.TreeSize1) {
				reached, err := IncludedPeak(peakIndex, proof.OldPeaks[i], proof.Witness[i])
				require.NoError(t, err)
				require.Contains(t, log.Accumulator, hex.EncodeToString(reached), name)
			}
			checked++
		}
	}
	require.Positive(t, checked)
}

func TestMMR01LeafValueCommitsPositionAndTSLeafData(t *testing.T) {
	digest := make([]byte, hashSize)
	at0, err := LeafValue(0, nil, digest)
	require.NoError(t, err)
	at1, err := LeafValue(1, nil, digest)
	require.NoError(t, err)
	withTS, err := LeafValue(0, []byte{0}, digest)
	require.NoError(t, err)
	require.NotEqual(t, at0, at1)
	require.NotEqual(t, at0, withTS)
	// Not the CLL-03 leaf (no position, no ts-leaf-data digest).
	cll := sha256.Sum256(append([]byte{0}, digest...))
	require.NotEqual(t, cll[:], at0)
}

func TestMMR01ArgumentErrors(t *testing.T) {
	zero := make([]byte, hashSize)
	tree, err := New(nil)
	require.NoError(t, err)
	tooLong := make([][]byte, 63)
	for i := range tooLong {
		tooLong[i] = zero
	}
	cases := map[string]func() error{
		"max-index": func() error { _, err := LeafValue(^uint64(0), nil, zero); return err },
		"short-digest": func() error {
			_, err := LeafValue(0, nil, make([]byte, 31))
			return err
		},
		"short-node-value": func() error {
			_, err := IncludedPeak(0, make([]byte, 31), nil)
			return err
		},
		"short-sibling": func() error {
			_, err := IncludedPeak(0, zero, [][]byte{make([]byte, 31)})
			return err
		},
		"path-too-long": func() error { _, err := IncludedPeak(0, zero, tooLong); return err },
		"path-past-uint64": func() error {
			_, err := IncludedPeak(^uint64(0)-1, zero, [][]byte{zero})
			return err
		},
		"encode-long-sibling": func() error {
			_, err := EncodeInclusionProof(0, [][]byte{make([]byte, 33)}, nil)
			return err
		},
		"append-short-leaf": func() error {
			_, err := tree.AppendLeafValue(make([]byte, 31))
			return err
		},
	}
	for name, bad := range cases {
		require.Error(t, bad(), name)
	}
}

func TestMMR01DecodeRefuses(t *testing.T) {
	zeros31 := hex.EncodeToString(make([]byte, 31))
	cases := map[string]string{
		"index-only-not-array-of-two": "8200",
		"trailing-byte":               "820080" + "00",
		"one-element":                 "81" + "00",
		"four-elements":               "84" + "00" + "80" + "41aa" + "41bb",
		"negative-index":              "82" + "20" + "80",
		"non-shortest-index":          "82" + "1800" + "80",
		"truncated-sibling":           "82" + "00" + "81" + "5820" + zeros31,
		"31-byte-sibling":             "82" + "00" + "81" + "581f" + zeros31,
		"empty-ts-leaf-data-present":  "83" + "00" + "80" + "40",
		"text-ts-leaf-data":           "83" + "00" + "80" + "60",
		"map":                         "a0",
		"indefinite-array":            "9f0080ff",
		"empty":                       "",
	}
	for name, blob := range cases {
		_, _, _, err := DecodeInclusionProof(unhex(t, blob))
		require.Error(t, err, name)
	}
}

func TestMMR01DecodeAcceptsTSLeafData(t *testing.T) {
	index, path, ts, err := DecodeInclusionProof(unhex(t, "83"+"07"+"80"+"49"+"010102030405060708"))
	require.NoError(t, err)
	require.Equal(t, uint64(7), index)
	require.Empty(t, path)
	require.Equal(t, "010102030405060708", hex.EncodeToString(ts))
}

// The greatest CBOR unsigned index decodes: Python's decoder takes it as a
// leaf with an empty path.
func TestMMR01DecodeAcceptsMaxIndex(t *testing.T) {
	index, path, ts, err := DecodeInclusionProof(unhex(t, "82"+"1bffffffffffffffff"+"80"))
	require.NoError(t, err)
	require.Equal(t, ^uint64(0), index)
	require.Empty(t, path)
	require.Empty(t, ts)
}
