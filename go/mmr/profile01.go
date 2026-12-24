package mmr

// Leaf values and inclusion proofs of draft-ietf-scitt-receipts-mmr-profile-01.
//
// The -01 profile fixes the leaf value (Section 4) and gives the inclusion
// proof an optional third element, ts-leaf-data (Section 5). Interior node
// values, sizes, accumulators and consistency proofs are unchanged. A CLL
// entry is the profile's entry-digest with empty ts-leaf-data; its leaf is
// LeafValue(size, nil, entry) under SHA-256 and LeafValueWith(SHA384, size,
// nil, entry) under SHA-384, where size is the tree size before the append
// (Section 9.1). Tree.Append writes that leaf when a SHA-256 tree was built
// with LeafFormatMMR01, and always on an MMR_SHA384 log;
// Tree.AppendLeafValue appends a leaf value the caller computed. The vectors in
// mmr-profile-01-vectors/ pin every value these produce; this mirrors
// python/checkpoint/profile01.py.

import (
	"encoding/binary"
	"fmt"
	"math"

	dtmmr "github.com/datatrails/go-datatrails-merklelog/mmr"
	"github.com/fxamacker/cbor/v2"
)

// MaxPeakHeight is the greatest height of a peak (Section 2); Section 6.1
// step 2 bounds the index height plus the inclusion path length by it.
const MaxPeakHeight = 62

var (
	inclusionProofEncoding = func() cbor.EncMode {
		mode, err := cbor.CoreDetEncOptions().EncMode()
		if err != nil {
			panic(err)
		}
		return mode
	}()
)

// profileIndexHeight is the height of the node at index. dtmmr.IndexHeight
// works on index+1, which wraps at 2^64 - 1; that index follows a perfect
// tree of 2^64 - 1 nodes, so it is a leaf.
func profileIndexHeight(index uint64) uint64 {
	if index == math.MaxUint64 {
		return 0
	}
	return dtmmr.IndexHeight(index)
}

func requireProfileIndex(index uint64) error {
	if index == math.MaxUint64 {
		return fmt.Errorf("index must be below 2^64 - 1")
	}
	return nil
}

// LeafValue returns SHA-256(0x00 || be64(index+1) || SHA-256(tsLeafData) ||
// entryDigest), where index is the zero-based MMR node index the leaf
// occupies (Section 4.3).
func LeafValue(index uint64, tsLeafData, entryDigest []byte) ([]byte, error) {
	return LeafValueWith(SHA256, index, tsLeafData, entryDigest)
}

// LeafValueWith is LeafValue with H the log hash h (SHA-384 for MMR_SHA384).
func LeafValueWith(h Hash, index uint64, tsLeafData, entryDigest []byte) ([]byte, error) {
	if !h.Valid() {
		return nil, fmt.Errorf("MMR hash is not set")
	}
	if err := requireProfileIndex(index); err != nil {
		return nil, err
	}
	if len(entryDigest) != h.Size() {
		return nil, fmt.Errorf("entry digest must be %d bytes (%s)", h.Size(), h)
	}
	var position [8]byte
	binary.BigEndian.PutUint64(position[:], index+1)
	return h.sum([]byte{0}, position[:], h.sum(tsLeafData), entryDigest), nil
}

// IncludedPeak returns the peak path implies for nodeValue at index (the
// profile's included_root, Section 6.2). It refuses a path element that is
// not 32 bytes and a path longer than Section 6.1 step 2 allows.
func IncludedPeak(index uint64, nodeValue []byte, path [][]byte) ([]byte, error) {
	return IncludedPeakWith(SHA256, index, nodeValue, path)
}

// IncludedPeakWith is IncludedPeak for a log of the hash h.
func IncludedPeakWith(h Hash, index uint64, nodeValue []byte, path [][]byte) ([]byte, error) {
	if !h.Valid() {
		return nil, fmt.Errorf("MMR hash is not set")
	}
	if err := requireProfileIndex(index); err != nil {
		return nil, err
	}
	if len(nodeValue) != h.Size() {
		return nil, fmt.Errorf("node value must be %d bytes (%s)", h.Size(), h)
	}
	g := profileIndexHeight(index)
	if g+uint64(len(path)) > MaxPeakHeight {
		return nil, fmt.Errorf("inclusion path is longer than any peak allows")
	}
	i := index
	root := append([]byte(nil), nodeValue...)
	for _, sibling := range path {
		if len(sibling) != h.Size() {
			return nil, fmt.Errorf("inclusion path element must be %d bytes (%s)", h.Size(), h)
		}
		step := uint64(2) << g // the parent of a left sibling follows its right sibling
		rightSibling := profileIndexHeight(i+1) > g
		if rightSibling {
			step = 1 // the parent of a right sibling is stored immediately after it
		}
		if i > math.MaxUint64-1-step {
			return nil, fmt.Errorf("inclusion path leaves the 64-bit index range")
		}
		i += step
		if rightSibling {
			root = h.interior(sibling, root, i)
		} else {
			root = h.interior(root, sibling, i)
		}
		g++
	}
	return root, nil
}

// EncodeInclusionProof returns the deterministic CBOR inclusion-proof-content
// [index, inclusion-path, ? ts-leaf-data]. ts-leaf-data is omitted when
// empty, so a proof has one encoding (Section 5).
func EncodeInclusionProof(index uint64, path [][]byte, tsLeafData []byte) ([]byte, error) {
	return EncodeInclusionProofWith(SHA256, index, path, tsLeafData)
}

// EncodeInclusionProofWith is EncodeInclusionProof for a log of the hash h.
func EncodeInclusionProofWith(h Hash, index uint64, path [][]byte, tsLeafData []byte) ([]byte, error) {
	if !h.Valid() {
		return nil, fmt.Errorf("MMR hash is not set")
	}
	if err := requireProfileIndex(index); err != nil {
		return nil, err
	}
	elems := make([][]byte, len(path))
	for n, sibling := range path {
		if len(sibling) != h.Size() {
			return nil, fmt.Errorf("inclusion path element must be %d bytes (%s)", h.Size(), h)
		}
		elems[n] = sibling
	}
	content := []any{index, elems}
	if len(tsLeafData) > 0 {
		content = append(content, tsLeafData)
	}
	encoded, err := inclusionProofEncoding.Marshal(content)
	if err != nil {
		return nil, fmt.Errorf("encode inclusion proof: %w", err)
	}
	return encoded, nil
}

// DecodeInclusionProof decodes inclusion-proof-content and returns the index,
// the inclusion path and ts-leaf-data (empty when absent). It refuses bytes
// that are not one deterministically encoded array of an unsigned index, an
// array of 32-byte node values and, optionally, a non-empty byte string. An
// empty ts-leaf-data element is refused because the profile requires it to
// be omitted.
func DecodeInclusionProof(blob []byte) (uint64, [][]byte, []byte, error) {
	return DecodeInclusionProofWith(SHA256, blob)
}

// DecodeInclusionProofWith is DecodeInclusionProof for a log of the hash h.
func DecodeInclusionProofWith(h Hash, blob []byte) (uint64, [][]byte, []byte, error) {
	if !h.Valid() {
		return 0, nil, nil, fmt.Errorf("MMR hash is not set")
	}
	d := strictDecoder{data: blob}
	count, err := d.head(4)
	if err != nil {
		return 0, nil, nil, err
	}
	if count != 2 && count != 3 {
		return 0, nil, nil, fmt.Errorf("inclusion proof must be [index, inclusion-path, ? ts-leaf-data]")
	}
	index, err := d.head(0)
	if err != nil {
		return 0, nil, nil, fmt.Errorf("inclusion proof index: %w", err)
	}
	pathLen, err := d.head(4)
	if err != nil {
		return 0, nil, nil, fmt.Errorf("inclusion-path: %w", err)
	}
	if pathLen > MaxPeakHeight {
		return 0, nil, nil, fmt.Errorf("inclusion path is longer than any peak allows")
	}
	path := make([][]byte, pathLen)
	for n := range path {
		sibling, err := d.bytes()
		if err != nil {
			return 0, nil, nil, fmt.Errorf("inclusion-path element: %w", err)
		}
		if len(sibling) != h.Size() {
			return 0, nil, nil, fmt.Errorf("every inclusion-path element must be %d bytes (%s)", h.Size(), h)
		}
		path[n] = sibling
	}
	ts := []byte{}
	if count == 3 {
		if ts, err = d.bytes(); err != nil {
			return 0, nil, nil, fmt.Errorf("ts-leaf-data: %w", err)
		}
		if len(ts) == 0 {
			return 0, nil, nil, fmt.Errorf("an empty ts-leaf-data must be omitted")
		}
	}
	if d.pos != len(d.data) {
		return 0, nil, nil, fmt.Errorf("trailing bytes after the inclusion proof")
	}
	if profileIndexHeight(index)+pathLen > MaxPeakHeight {
		return 0, nil, nil, fmt.Errorf("inclusion path is longer than any peak allows")
	}
	return index, path, ts, nil
}

// strictDecoder reads the definite-length, shortest-form CBOR heads of the
// three major types an inclusion proof uses.
type strictDecoder struct {
	data []byte
	pos  int
}

// head reads one item head of the given major type and returns its argument.
func (d *strictDecoder) head(major byte) (uint64, error) {
	if d.pos >= len(d.data) {
		return 0, fmt.Errorf("CBOR item is truncated")
	}
	initial := d.data[d.pos]
	if initial>>5 != major {
		return 0, fmt.Errorf("CBOR major type %d, want %d", initial>>5, major)
	}
	info := initial & 0x1f
	d.pos++
	if info < 24 {
		return uint64(info), nil
	}
	if info > 27 {
		return 0, fmt.Errorf("an indefinite or reserved CBOR length")
	}
	width := 1 << (info - 24)
	if len(d.data)-d.pos < width {
		return 0, fmt.Errorf("CBOR item is truncated")
	}
	var arg uint64
	for _, b := range d.data[d.pos : d.pos+width] {
		arg = arg<<8 | uint64(b)
	}
	d.pos += width
	if arg < [...]uint64{24, 1 << 8, 1 << 16, 1 << 32}[info-24] {
		return 0, fmt.Errorf("CBOR argument is not in its shortest form")
	}
	return arg, nil
}

// bytes reads one definite-length byte string.
func (d *strictDecoder) bytes() ([]byte, error) {
	length, err := d.head(2)
	if err != nil {
		return nil, err
	}
	if length > uint64(len(d.data)-d.pos) {
		return nil, fmt.Errorf("CBOR item is truncated")
	}
	end := d.pos + int(length)
	value := append([]byte{}, d.data[d.pos:end]...)
	d.pos = end
	return value, nil
}
