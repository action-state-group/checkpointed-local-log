package mmr

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"sync"

	dtmmr "github.com/datatrails/go-datatrails-merklelog/mmr"
	"github.com/fxamacker/cbor/v2"
)

const hashSize = sha256.Size

// maxMMRSize mirrors the Python reference's MAX_MMR_SIZE (2**50): range
// verification refuses absurd sizes before any traversal, matching
// core.verify_range so a size accepted here is also accepted there.
const maxMMRSize uint64 = 1 << 50

// Tree is an in-memory DataTrails-compatible bagged MMR.
type Tree struct {
	mu     sync.RWMutex
	nodes  [][]byte
	format LeafFormat
}

// InclusionProof proves that an identity is committed at LeafIndex in Size.
// Witness is the sibling path to the leaf's peak; PeaksLeft and PeaksRight
// are the remaining peaks in their accumulator order.
type InclusionProof struct {
	V          uint64
	Kind       string
	Size       uint64
	LeafIndex  uint64
	Witness    [][]byte
	PeaksLeft  [][]byte
	PeaksRight [][]byte
}

// RangeProof carries the leaf-independent sibling set for the inclusive leaf
// range [FromIndex, ToIndex] against the MMR of Size nodes. Unlike a
// two-endpoint inclusion check, every leaf in the range participates in the
// hash chain: the verifier supplies each leaf's body digest and the proof
// supplies only the O(log size) node hashes those leaves cannot derive.
// Witness holds node hashes in DFS visitation order.
type RangeProof struct {
	V         uint64
	Kind      string
	Size      uint64
	FromIndex uint64
	ToIndex   uint64
	Witness   [][]byte
}

// ConsistencyProof proves that NewSize append-only extends OldSize.
type ConsistencyProof struct {
	V        uint64
	Kind     string
	OldSize  uint64
	NewSize  uint64
	OldPeaks [][]byte
	Witness  [][][]byte
	NewPeaks [][]byte
}

// New restores a Tree from its complete ordered node sequence. Append writes
// DefaultLeafFormat leaves; to continue a log written in another format, use
// NewWithLeafFormat.
func New(nodes [][]byte) (*Tree, error) {
	return NewWithLeafFormat(nodes, DefaultLeafFormat)
}

// NewWithLeafFormat restores a Tree whose Append writes format leaves. The
// zero LeafFormat means DefaultLeafFormat. It does not check that nodes were
// written in format: a Tree holds no entries to check them against (see
// DetectLeafFormat).
func NewWithLeafFormat(nodes [][]byte, format LeafFormat) (*Tree, error) {
	format = format.orDefault()
	if err := format.Validate(); err != nil {
		return nil, err
	}
	tree := &Tree{nodes: cloneProof(nodes), format: format}
	if !validMMRSize(uint64(len(tree.nodes))) {
		return nil, fmt.Errorf("invalid complete MMR size %d", len(tree.nodes))
	}
	for index, node := range tree.nodes {
		if len(node) != hashSize {
			return nil, fmt.Errorf("node %d has length %d", index, len(node))
		}
		height := dtmmr.IndexHeight(uint64(index))
		if height == 0 {
			continue
		}
		left := uint64(index) - (2 << (height - 1))
		right := uint64(index) - 1
		hasher := sha256.New()
		var position [8]byte
		binary.BigEndian.PutUint64(position[:], uint64(index)+1)
		hasher.Write(position[:])
		hasher.Write(tree.nodes[left])
		hasher.Write(tree.nodes[right])
		if !bytes.Equal(node, hasher.Sum(nil)) {
			return nil, fmt.Errorf("interior node %d does not match its children", index)
		}
	}
	return tree, nil
}

// AppendHexIdentity decodes and appends one lowercase hexadecimal identity.
func (t *Tree) AppendHexIdentity(identity string) (uint64, error) {
	id, err := hex.DecodeString(identity)
	if err != nil || len(id) != hashSize || hex.EncodeToString(id) != identity {
		return 0, fmt.Errorf("identity must be 64 lowercase hexadecimal characters")
	}
	return t.Append(id)
}

// Append commits an application-neutral 32-byte record identity as the next
// CLL leaf, computed in the tree's leaf format (LeafFormatMMR01 unless the
// tree was built with NewWithLeafFormat), and returns the new MMR size.
func (t *Tree) Append(value []byte) (uint64, error) {
	if len(value) != hashSize {
		return 0, fmt.Errorf("CLL leaf value must be exactly 32 bytes")
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	leaf, err := t.format.Leaf(uint64(len(t.nodes)), value)
	if err != nil {
		return 0, err
	}
	return t.addLeafLocked(leaf)
}

// LeafFormat returns the format Append writes leaves in.
func (t *Tree) LeafFormat() LeafFormat {
	return t.format.orDefault()
}

// AppendLeafValue appends an already-computed 32-byte leaf value as the next
// leaf node, without hashing it again, and returns the new MMR size. It is
// the append for profile -01 leaf values (see LeafValue).
func (t *Tree) AppendLeafValue(leaf []byte) (uint64, error) {
	if len(leaf) != hashSize {
		return 0, fmt.Errorf("MMR leaf value must be exactly 32 bytes")
	}
	return t.appendLeaf(leaf)
}

func (t *Tree) appendLeaf(leaf []byte) (uint64, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.addLeafLocked(leaf)
}

func (t *Tree) addLeafLocked(leaf []byte) (uint64, error) {
	size, err := dtmmr.AddHashedLeaf((*nodeStore)(t), sha256.New(), leaf)
	if err != nil {
		return 0, fmt.Errorf("append MMR leaf: %w", err)
	}
	return size, nil
}

func (t *Tree) Size() uint64 {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return uint64(len(t.nodes))
}

func (t *Tree) Nodes() [][]byte {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return cloneProof(t.nodes)
}

func (t *Tree) Root() ([]byte, error) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	if len(t.nodes) == 0 {
		return make([]byte, hashSize), nil
	}
	root, err := dtmmr.GetRoot(uint64(len(t.nodes)), (*nodeStore)(t), sha256.New())
	if err != nil {
		return nil, fmt.Errorf("compute bagged MMR root: %w", err)
	}
	return append([]byte(nil), root...), nil
}

// PeakHashesAt returns the ordered accumulator peaks at a complete historical
// MMR size. The order is tallest-to-smallest, matching the MMR commitment
// object carried by the CLL checkpoint COSE wire profile.
func (t *Tree) PeakHashesAt(size uint64) ([][]byte, error) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.peakHashesAtLocked(size)
}

func (t *Tree) peakHashesAtLocked(size uint64) ([][]byte, error) {
	if size == 0 {
		return [][]byte{}, nil
	}
	if size > uint64(len(t.nodes)) || !validMMRSize(size) {
		return nil, fmt.Errorf("invalid historical MMR size %d", size)
	}
	peaks, err := dtmmr.PeakHashes((*nodeStore)(t), size-1)
	if err != nil {
		return nil, fmt.Errorf("read MMR peaks at size %d: %w", size, err)
	}
	return cloneProof(peaks), nil
}

// InclusionProofAt generates the Python-reference-shaped inclusion proof for
// leafIndex at a complete historical MMR size.
func (t *Tree) InclusionProofAt(leafIndex, size uint64) (InclusionProof, error) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	if size > uint64(len(t.nodes)) || !validMMRSize(size) || leafIndex >= dtmmr.LeafCount(size) {
		return InclusionProof{}, fmt.Errorf("invalid MMR inclusion position")
	}
	leafPosition := dtmmr.MMRIndex(leafIndex)
	peakPositions := dtmmr.Peaks(size - 1)
	peakIndex := containingPeak(uint64(leafPosition), peakPositions)
	if peakIndex < 0 {
		return InclusionProof{}, fmt.Errorf("leaf index %d is not contained in MMR", leafIndex)
	}
	peak := peakPositions[peakIndex]
	steps, ok := pathToPeak(peak, dtmmr.IndexHeight(peak), uint64(leafPosition))
	if !ok {
		return InclusionProof{}, fmt.Errorf("leaf index %d has no path to MMR peak", leafIndex)
	}
	witness := make([][]byte, len(steps))
	for index, step := range steps {
		witness[index] = append([]byte(nil), t.nodes[step.sibling]...)
	}
	allPeaks, err := t.peakHashesAtLocked(size)
	if err != nil {
		return InclusionProof{}, fmt.Errorf("read MMR peaks at size %d: %w", size, err)
	}
	return InclusionProof{
		V:          1,
		Kind:       "inclusion",
		Size:       size,
		LeafIndex:  leafIndex,
		Witness:    witness,
		PeaksLeft:  cloneProof(allPeaks[:peakIndex]),
		PeaksRight: cloneProof(allPeaks[peakIndex+1:]),
	}, nil
}

// InclusionProof generates the Python-reference-shaped inclusion proof for
// leafIndex at a complete historical MMR size.
func (t *Tree) InclusionProof(leafIndex, size uint64) (InclusionProof, error) {
	return t.InclusionProofAt(leafIndex, size)
}

// ConsistencyProofAt generates the Python-reference-shaped consistency proof
// between two complete historical MMR sizes.
func (t *Tree) ConsistencyProofAt(oldSize, newSize uint64) (ConsistencyProof, error) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	if oldSize > newSize || newSize > uint64(len(t.nodes)) || !validMMRSize(oldSize) || !validMMRSize(newSize) {
		return ConsistencyProof{}, fmt.Errorf("invalid MMR consistency sizes")
	}
	oldPositions := peakPositions(oldSize)
	newPositions := peakPositions(newSize)
	oldPeaks, err := t.peakHashesAtLocked(oldSize)
	if err != nil {
		return ConsistencyProof{}, fmt.Errorf("read old MMR peaks: %w", err)
	}
	newPeaks, err := t.peakHashesAtLocked(newSize)
	if err != nil {
		return ConsistencyProof{}, fmt.Errorf("read new MMR peaks: %w", err)
	}
	witness := make([][][]byte, len(oldPositions))
	for index, oldPeak := range oldPositions {
		containing := containingPeak(oldPeak, newPositions)
		if containing < 0 {
			return ConsistencyProof{}, fmt.Errorf("old peak %d is not contained in new MMR", oldPeak)
		}
		steps, ok := pathToPeak(newPositions[containing], dtmmr.IndexHeight(newPositions[containing]), oldPeak)
		if !ok {
			return ConsistencyProof{}, fmt.Errorf("old peak %d has no path to new peak", oldPeak)
		}
		witness[index] = make([][]byte, len(steps))
		for stepIndex, step := range steps {
			witness[index][stepIndex] = append([]byte(nil), t.nodes[step.sibling]...)
		}
	}
	return ConsistencyProof{V: 1, Kind: "consistency", OldSize: oldSize, NewSize: newSize, OldPeaks: cloneProof(oldPeaks), Witness: cloneWitness(witness), NewPeaks: cloneProof(newPeaks)}, nil
}

// ConsistencyProof generates the Python-reference-shaped consistency proof
// between two complete historical MMR sizes.
func (t *Tree) ConsistencyProof(oldSize, newSize uint64) (ConsistencyProof, error) {
	return t.ConsistencyProofAt(oldSize, newSize)
}

// RangeProofAt generates the Python-reference-shaped range proof for the
// inclusive leaf range [fromIndex, toIndex] at a complete historical MMR size.
func (t *Tree) RangeProofAt(fromIndex, toIndex, size uint64) (RangeProof, error) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	if toIndex < fromIndex {
		return RangeProof{}, fmt.Errorf("invalid range [%d, %d]", fromIndex, toIndex)
	}
	if size > uint64(len(t.nodes)) || !validMMRSize(size) {
		return RangeProof{}, fmt.Errorf("invalid MMR range size %d", size)
	}
	leaves := dtmmr.LeafCount(size)
	if toIndex >= leaves {
		return RangeProof{}, fmt.Errorf("to_index %d out of range for size %d (%d leaves)", toIndex, size, leaves)
	}
	positions := peakPositions(size)
	witness := [][]byte{}
	var leafStart uint64
	for _, peak := range positions {
		height := dtmmr.IndexHeight(peak)
		t.rangeWitnesses(peak, height, leafStart, fromIndex, toIndex, &witness)
		leafStart += uint64(1) << height
	}
	return RangeProof{V: 1, Kind: "range", Size: size, FromIndex: fromIndex, ToIndex: toIndex, Witness: witness}, nil
}

// RangeProof generates the Python-reference-shaped range proof for the
// inclusive leaf range [fromIndex, toIndex] at a complete historical MMR size.
func (t *Tree) RangeProof(fromIndex, toIndex, size uint64) (RangeProof, error) {
	return t.RangeProofAt(fromIndex, toIndex, size)
}

// rangeWitnesses depth-first walks the subtree rooted at the 0-based node
// position peak (covering leaf indices [leafStart, leafStart+2**height-1]):
// it appends one witness hash for every maximal subtree wholly outside
// [lo, hi], recurses into any subtree the range only partially covers, and
// contributes nothing for a subtree wholly inside [lo, hi] (the verifier
// rebuilds that part from the body leaf hashes it already holds). Mirrors the
// Python reference _range_witnesses; callers hold t.mu.
func (t *Tree) rangeWitnesses(peak, height, leafStart, lo, hi uint64, out *[][]byte) {
	leafEnd := leafStart + (uint64(1) << height) - 1
	if leafEnd < lo || leafStart > hi {
		*out = append(*out, append([]byte(nil), t.nodes[peak]...))
		return
	}
	if leafStart >= lo && leafEnd <= hi {
		return
	}
	half := uint64(1) << (height - 1)
	t.rangeWitnesses(peak-(uint64(1)<<height), height-1, leafStart, lo, hi, out)
	t.rangeWitnesses(peak-1, height-1, leafStart+half, lo, hi, out)
}

// VerifyConsistency validates the accumulator consistency proof carried by the
// CLL checkpoint COSE profile.
func VerifyConsistency(oldRoot, newRoot []byte, proof ConsistencyProof) bool {
	if len(oldRoot) != hashSize || len(newRoot) != hashSize || proof.V != 1 || proof.Kind != "consistency" || proof.OldSize > proof.NewSize || !validMMRSize(proof.OldSize) || !validMMRSize(proof.NewSize) {
		return false
	}
	oldPositions := peakPositions(proof.OldSize)
	newPositions := peakPositions(proof.NewSize)
	if len(proof.OldPeaks) != len(oldPositions) || len(proof.NewPeaks) != len(newPositions) || len(proof.Witness) != len(oldPositions) {
		return false
	}
	for _, collection := range [][][]byte{proof.OldPeaks, proof.NewPeaks} {
		for _, node := range collection {
			if len(node) != hashSize {
				return false
			}
		}
	}
	if !bytes.Equal(RootFromPeaks(proof.OldPeaks), oldRoot) || !bytes.Equal(RootFromPeaks(proof.NewPeaks), newRoot) {
		return false
	}
	for index, oldPeak := range oldPositions {
		containing := containingPeak(oldPeak, newPositions)
		if containing < 0 {
			return false
		}
		steps, ok := pathToPeak(newPositions[containing], dtmmr.IndexHeight(newPositions[containing]), oldPeak)
		if !ok || len(steps) != len(proof.Witness[index]) {
			return false
		}
		accumulator := append([]byte(nil), proof.OldPeaks[index]...)
		for stepIndex, step := range steps {
			sibling := proof.Witness[index][stepIndex]
			if len(sibling) != hashSize {
				return false
			}
			if step.targetIsRight {
				accumulator = interiorHash(sibling, accumulator, step.parent)
			} else {
				accumulator = interiorHash(accumulator, sibling, step.parent)
			}
		}
		if !bytes.Equal(accumulator, proof.NewPeaks[containing]) {
			return false
		}
	}
	return true
}

// VerifyInclusion validates a 32-byte CLL identity against an inclusion proof,
// computing its leaf in DefaultLeafFormat. Use VerifyInclusionWithLeafFormat
// for a proof from a log written in another format.
func VerifyInclusion(root []byte, size, leafIndex uint64, value []byte, proof InclusionProof) bool {
	return VerifyInclusionWithLeafFormat(DefaultLeafFormat, root, size, leafIndex, value, proof)
}

// VerifyInclusionWithLeafFormat is VerifyInclusion with the leaf computed in
// format. It returns false for an unknown format.
func VerifyInclusionWithLeafFormat(format LeafFormat, root []byte, size, leafIndex uint64, value []byte, proof InclusionProof) bool {
	if format.orDefault().Validate() != nil {
		return false
	}
	if len(root) != hashSize || len(value) != hashSize || proof.V != 1 || proof.Kind != "inclusion" || proof.Size != size || proof.LeafIndex != leafIndex || !validMMRSize(size) || leafIndex >= dtmmr.LeafCount(size) {
		return false
	}
	positions := peakPositions(size)
	leafPosition := uint64(dtmmr.MMRIndex(leafIndex))
	peakIndex := containingPeak(leafPosition, positions)
	if peakIndex < 0 || len(proof.PeaksLeft) != peakIndex || len(proof.PeaksRight) != len(positions)-peakIndex-1 {
		return false
	}
	steps, ok := pathToPeak(positions[peakIndex], dtmmr.IndexHeight(positions[peakIndex]), leafPosition)
	if !ok || len(steps) != len(proof.Witness) {
		return false
	}
	leaf, err := format.Leaf(leafPosition, value)
	if err != nil {
		return false
	}
	accumulator := leaf
	for index, step := range steps {
		sibling := proof.Witness[index]
		if len(sibling) != hashSize {
			return false
		}
		if step.targetIsRight {
			accumulator = interiorHash(sibling, accumulator, step.parent)
		} else {
			accumulator = interiorHash(accumulator, sibling, step.parent)
		}
	}
	peaks := make([][]byte, 0, len(positions))
	for _, collection := range [][][]byte{proof.PeaksLeft, [][]byte{accumulator}, proof.PeaksRight} {
		for _, peak := range collection {
			if len(peak) != hashSize {
				return false
			}
			peaks = append(peaks, peak)
		}
	}
	return bytes.Equal(RootFromPeaks(peaks), root)
}

// VerifyRange validates the inclusive leaf range [fromIndex, toIndex] against
// a range proof. It never panics and returns false on any problem. Every leaf
// in the range participates, so an altered, deleted, or replaced interior leaf
// changes the peak it falls under and is caught here. bodyDigests[i] is the
// body digest for leaf index fromIndex+i. Leaves are computed in
// DefaultLeafFormat; use VerifyRangeWithLeafFormat for a range of a log
// written in another format.
func VerifyRange(root []byte, size, fromIndex, toIndex uint64, bodyDigests [][]byte, proof RangeProof) bool {
	return VerifyRangeWithLeafFormat(DefaultLeafFormat, root, size, fromIndex, toIndex, bodyDigests, proof)
}

// VerifyRangeWithLeafFormat is VerifyRange with every leaf computed in format.
// It returns false for an unknown format.
func VerifyRangeWithLeafFormat(format LeafFormat, root []byte, size, fromIndex, toIndex uint64, bodyDigests [][]byte, proof RangeProof) bool {
	if format.orDefault().Validate() != nil {
		return false
	}
	if len(root) != hashSize || proof.V != 1 || proof.Kind != "range" {
		return false
	}
	if size >= maxMMRSize {
		return false
	}
	if proof.Size != size || proof.FromIndex != fromIndex || proof.ToIndex != toIndex {
		return false
	}
	if toIndex < fromIndex || uint64(len(bodyDigests)) != toIndex-fromIndex+1 {
		return false
	}
	leaves, ok := LeafCount(size)
	if !ok || toIndex >= leaves {
		return false
	}
	for _, digest := range bodyDigests {
		if len(digest) != hashSize {
			return false
		}
	}
	for _, node := range proof.Witness {
		if len(node) != hashSize {
			return false
		}
	}
	digestByIndex := make(map[uint64][]byte, len(bodyDigests))
	for index, digest := range bodyDigests {
		digestByIndex[fromIndex+uint64(index)] = digest
	}
	positions := peakPositions(size)
	cursor := 0
	reconstructed := make([][]byte, 0, len(positions))
	var leafStart uint64
	for _, peak := range positions {
		height := dtmmr.IndexHeight(peak)
		node, ok := reconstructRangeSubtree(format, peak, height, leafStart, fromIndex, toIndex, digestByIndex, proof.Witness, &cursor)
		if !ok {
			return false
		}
		reconstructed = append(reconstructed, node)
		leafStart += uint64(1) << height
	}
	if cursor != len(proof.Witness) {
		return false
	}
	return bytes.Equal(RootFromPeaks(reconstructed), root)
}

// reconstructRangeSubtree rebuilds the hash of the subtree rooted at the 0-based
// node position peak. A subtree wholly outside [lo, hi] consumes one witness
// hash; a leaf wholly inside is rebuilt from its body digest; a partially
// covered subtree recurses. Mirrors the Python reference
// _reconstruct_range_subtree. It reports false instead of panicking when the
// witness is exhausted or a required body digest is missing.
func reconstructRangeSubtree(format LeafFormat, peak, height, leafStart, lo, hi uint64, digestByIndex map[uint64][]byte, witness [][]byte, cursor *int) ([]byte, bool) {
	leafEnd := leafStart + (uint64(1) << height) - 1
	if leafEnd < lo || leafStart > hi {
		if *cursor >= len(witness) {
			return nil, false
		}
		node := witness[*cursor]
		*cursor++
		return node, true
	}
	if height == 0 {
		body, ok := digestByIndex[leafStart]
		if !ok {
			return nil, false
		}
		// A height-0 subtree is the leaf itself, at node index peak.
		leaf, err := format.Leaf(peak, body)
		if err != nil {
			return nil, false
		}
		return leaf, true
	}
	half := uint64(1) << (height - 1)
	left, ok := reconstructRangeSubtree(format, peak-(uint64(1)<<height), height-1, leafStart, lo, hi, digestByIndex, witness, cursor)
	if !ok {
		return nil, false
	}
	right, ok := reconstructRangeSubtree(format, peak-1, height-1, leafStart+half, lo, hi, digestByIndex, witness, cursor)
	if !ok {
		return nil, false
	}
	return interiorHash(left, right, peak), true
}

// RootFromPeaks bags an ordered tallest-to-smallest accumulator into the
// scalar root used by the local CLL proof API.
func RootFromPeaks(peaks [][]byte) []byte {
	if len(peaks) == 0 {
		return make([]byte, hashSize)
	}
	return dtmmr.HashPeaksRHS(sha256.New(), cloneProof(peaks))
}

// CommitmentObject returns the canonical CBOR encoding of ordered MMR peaks
// carried by the CLL checkpoint wire profile.
func CommitmentObject(peaks [][]byte) ([]byte, error) {
	if peaks == nil {
		peaks = [][]byte{}
	}
	for _, peak := range peaks {
		if len(peak) != hashSize {
			return nil, fmt.Errorf("MMR peaks must be 32 bytes")
		}
	}
	mode, err := cbor.CanonicalEncOptions().EncMode()
	if err != nil {
		return nil, fmt.Errorf("create canonical CBOR encoder: %w", err)
	}
	encoded, err := mode.Marshal(peaks)
	if err != nil {
		return nil, fmt.Errorf("encode MMR commitment: %w", err)
	}
	return encoded, nil
}

type pathStep struct {
	sibling       uint64
	targetIsRight bool
	parent        uint64
}

func containingPeak(position uint64, peaks []uint64) int {
	for index, peak := range peaks {
		height := dtmmr.IndexHeight(peak)
		mountainSize := (uint64(1) << (height + 1)) - 1
		start := peak - mountainSize + 1
		if position >= start && position <= peak {
			return index
		}
	}
	return -1
}

func pathToPeak(root, height, target uint64) ([]pathStep, bool) {
	steps := make([]pathStep, 0, height)
	currentRoot := root
	currentHeight := height
	for currentHeight > 0 && currentRoot != target {
		leftSize := (uint64(1) << currentHeight) - 1
		leftRoot := currentRoot - leftSize - 1
		rightRoot := currentRoot - 1
		if target <= leftRoot {
			steps = append(steps, pathStep{sibling: rightRoot, parent: currentRoot})
			currentRoot = leftRoot
		} else {
			steps = append(steps, pathStep{sibling: leftRoot, targetIsRight: true, parent: currentRoot})
			currentRoot = rightRoot
		}
		currentHeight--
	}
	if currentRoot != target {
		return nil, false
	}
	for left, right := 0, len(steps)-1; left < right; left, right = left+1, right-1 {
		steps[left], steps[right] = steps[right], steps[left]
	}
	return steps, true
}

func interiorHash(left, right []byte, position uint64) []byte {
	hasher := sha256.New()
	var encoded [8]byte
	binary.BigEndian.PutUint64(encoded[:], position+1)
	hasher.Write(encoded[:])
	hasher.Write(left)
	hasher.Write(right)
	return hasher.Sum(nil)
}

func cloneWitness(input [][][]byte) [][][]byte {
	output := make([][][]byte, len(input))
	for index := range input {
		output[index] = cloneProof(input[index])
	}
	return output
}

// VerifyHexInclusion decodes an identity and verifies its MMR inclusion proof.
func VerifyHexInclusion(root []byte, mmrSize, leafIndex uint64, identity string, proof InclusionProof) bool {
	id, err := hex.DecodeString(identity)
	if err != nil || len(id) != hashSize || hex.EncodeToString(id) != identity {
		return false
	}
	return VerifyInclusion(root, mmrSize, leafIndex, id, proof)
}

func peakPositions(size uint64) []uint64 {
	if size == 0 {
		return nil
	}
	return dtmmr.Peaks(size - 1)
}

func validMMRSize(size uint64) bool {
	if size == 0 {
		return true
	}
	// Leave enough arithmetic headroom for FirstMMRSize's peak completion.
	if size > (1<<63)-1 {
		return false
	}
	return dtmmr.FirstMMRSize(size-1) == size
}

// LeafCount returns the committed leaf count for a complete MMR size.
func LeafCount(size uint64) (uint64, bool) {
	if !validMMRSize(size) {
		return 0, false
	}
	return dtmmr.LeafCount(size), true
}

type nodeStore Tree

func (s *nodeStore) Get(index uint64) ([]byte, error) {
	if index >= uint64(len(s.nodes)) {
		return nil, dtmmr.ErrNotFound
	}
	return s.nodes[index], nil
}

func (s *nodeStore) Append(value []byte) (uint64, error) {
	s.nodes = append(s.nodes, append([]byte(nil), value...))
	return uint64(len(s.nodes)), nil
}

func cloneProof(input [][]byte) [][]byte {
	result := make([][]byte, len(input))
	for index, value := range input {
		result[index] = append([]byte(nil), value...)
	}
	return result
}
