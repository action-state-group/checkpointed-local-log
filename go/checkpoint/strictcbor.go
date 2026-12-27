// SPDX-License-Identifier: Apache-2.0

package checkpoint

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math"
	"unicode/utf8"
)

// The encoding rule every library applies to a checkpoint's claims map and,
// except for map order, to its protected header: one CBOR
// item with definite lengths, every argument and float in its shortest form,
// no tag, no simple value but false, true and null, valid UTF-8, integer or
// text map keys with none repeated, at most strictMaxDepth levels and
// strictMaxItems array elements and map entries. `ordered` also requires the
// map keys of RFC 8949 Section 4.2.1: ascending by their encoded bytes.
//
// The value of a claim the verifier does not know is read in opaque mode: a
// tag (its content one level deeper, not interpreted) and any simple value are
// accepted there, and everything else above still holds.
const (
	strictMaxDepth = 16
	strictMaxItems = 10000
)

type strictReader struct {
	data    []byte
	ordered bool
	left    uint64
	// int64Only refuses an integer outside int64.
	int64Only bool
	// known names the claims of the top-level map this library reads; any
	// other text-keyed entry has an opaque value. Nil for any other map.
	known map[string]bool
	// opaque admits tags and simple values in the item being read.
	opaque bool
}

func checkStrictCBOR(data []byte, ordered bool) error {
	return readStrictItem(strictReader{data: data, ordered: ordered, left: strictMaxItems})
}

// checkProtectedHeader is the rule for a checkpoint's protected header: strict,
// in any map order, with every integer, label or value, within int64 (the COSE
// libraries cannot all read a wider one).
func checkProtectedHeader(data []byte) error {
	return readStrictItem(strictReader{data: data, left: strictMaxItems, int64Only: true})
}

// unprotectedDepth is where the count of a statement's unprotected header
// starts: the header nests as deep as the protected header and the payload,
// its own map counted and the COSE_Sign1 tag and array not.
const unprotectedDepth = 0

// checkUnprotectedHeader is the rule for a checkpoint's unprotected header,
// read as sent: a map in any key order whose values are read as an unknown
// claim's value is (tags, simple values and integers of any size are accepted
// and ignored), with the map key rule and every encoding rule above.
func checkUnprotectedHeader(data []byte) error {
	if len(data) == 0 || data[0]>>5 != 5 {
		return fmt.Errorf("not a map")
	}
	reader := strictReader{data: data, left: strictMaxItems, opaque: true}
	if err := reader.item(unprotectedDepth); err != nil {
		return err
	}
	if len(reader.data) != 0 {
		return fmt.Errorf("trailing bytes after the CBOR item")
	}
	return nil
}

func readStrictItem(reader strictReader) error {
	if err := reader.item(0); err != nil {
		return err
	}
	if len(reader.data) != 0 {
		return fmt.Errorf("trailing bytes after the CBOR item")
	}
	return nil
}

// claimEntries returns the encoded value of each claim of a deterministically
// encoded claims map, whose keys are text strings.
//
// With ordered false it drops only the map key order, which tells a claims map
// out of order from any other that is not deterministically encoded.
func claimEntries(data []byte, ordered bool) (map[string][]byte, error) {
	return textEntries(data, true, ordered, claimSet)
}

// textEntries returns the encoded value of each text-keyed entry of a
// deterministically encoded map. An integer key is refused when onlyText is
// set and left out otherwise.
func textEntries(data []byte, onlyText, ordered bool, known map[string]bool) (map[string][]byte, error) {
	entries := map[string][]byte{}
	if err := eachTextEntry(data, onlyText, ordered, known, func(name string, value []byte) { entries[name] = value }); err != nil {
		return nil, err
	}
	return entries, nil
}

// claimNames returns the claim names of a claims map in wire order, read as
// claimEntries reads it with the map key order dropped.
func claimNames(data []byte) ([]string, error) {
	var names []string
	if err := eachTextEntry(data, true, false, claimSet, func(name string, _ []byte) { names = append(names, name) }); err != nil {
		return nil, err
	}
	return names, nil
}

// eachTextEntry calls each with the name and encoded value of each text-keyed
// entry of a deterministically encoded map, in wire order.
func eachTextEntry(data []byte, onlyText, ordered bool, known map[string]bool, each func(name string, value []byte)) error {
	reader := strictReader{data: data, ordered: ordered, left: strictMaxItems, known: known}
	major, count, err := reader.head()
	if err != nil {
		return err
	}
	if major != 5 {
		return fmt.Errorf("claims are not a map")
	}
	err = reader.entries(0, count, func(key, value []byte) error {
		if key[0]>>5 != 3 {
			if onlyText {
				return fmt.Errorf("claim name is not a text string")
			}
			return nil
		}
		name := strictReader{data: key}
		_, length, err := name.head()
		if err != nil {
			return err
		}
		each(string(name.data[:length]), value)
		return nil
	})
	if err != nil {
		return err
	}
	if len(reader.data) != 0 {
		return fmt.Errorf("trailing bytes after the CBOR item")
	}
	return nil
}

// minimalBignum reports whether data, what follows the head of tag, is not a
// bignum written wider than preferred serialization allows (RFC 8949 Section
// 3.4.3): one that major type 0 or 1 can carry, or one with a leading zero.
func minimalBignum(tag uint64, data []byte) bool {
	if (tag != 2 && tag != 3) || len(data) == 0 || data[0]>>5 != 2 {
		return true
	}
	reader := strictReader{data: data}
	_, length, err := reader.head()
	return err == nil && length > 8 && len(reader.data) > 0 && reader.data[0] != 0
}

// head reads an item's major type and argument. For major type 7 the argument
// is the simple value or the float's bits, which item checks.
func (r *strictReader) head() (byte, uint64, error) {
	if len(r.data) == 0 {
		return 0, 0, fmt.Errorf("truncated CBOR")
	}
	major, info := r.data[0]>>5, r.data[0]&31
	r.data = r.data[1:]
	if info < 24 {
		return major, uint64(info), nil
	}
	if info > 27 {
		return 0, 0, fmt.Errorf("indefinite or reserved CBOR length")
	}
	width := 1 << (info - 24)
	if len(r.data) < width {
		return 0, 0, fmt.Errorf("truncated CBOR")
	}
	var wide [8]byte
	copy(wide[8-width:], r.data[:width])
	arg := binary.BigEndian.Uint64(wide[:])
	r.data = r.data[width:]
	if major == 7 {
		// An extended simple value (info 24) holds 32 to 255; below 32 it
		// is not well formed (RFC 8949 Section 3.3).
		if info == 24 {
			if arg < 32 {
				return 0, 0, fmt.Errorf("CBOR simple value is not in its shortest form")
			}
		} else if !shortestFloat(width, arg) {
			return 0, 0, fmt.Errorf("CBOR simple value or float is not in its shortest form")
		}
		// A float's value is not an argument; report it as one marker.
		return major, math.MaxUint64, nil
	}
	if arg < [4]uint64{24, 1 << 8, 1 << 16, 1 << 32}[info-24] {
		return 0, 0, fmt.Errorf("CBOR argument is not in its shortest form")
	}
	return major, arg, nil
}

// shortestFloat reports whether no narrower float holds the same value, with
// 0x7e00 the one NaN (RFC 8949 Section 4.2.2).
func shortestFloat(width int, bits uint64) bool {
	switch width {
	case 2:
		return bits&0x7c00 != 0x7c00 || bits&0x03ff == 0 || bits == 0x7e00
	case 4:
		f := math.Float32frombits(uint32(bits))
		return f == f && !fitsHalf(float64(f))
	}
	f := math.Float64frombits(bits)
	return f == f && float64(float32(f)) != f
}

func fitsHalf(f float64) bool {
	if f == 0 || math.IsInf(f, 0) {
		return true
	}
	abs := math.Abs(f)
	if abs < 0x1p-14 {
		return math.Trunc(abs*0x1p24) == abs*0x1p24
	}
	if abs > 65504 {
		return false
	}
	// A half keeps 10 fraction bits of the 52.
	return math.Float64bits(f)&(1<<42-1) == 0
}

func (r *strictReader) item(depth int) error {
	if depth > strictMaxDepth {
		return fmt.Errorf("CBOR nested too deeply")
	}
	if len(r.data) == 0 {
		return fmt.Errorf("truncated CBOR")
	}
	initial := r.data[0]
	major, arg, err := r.head()
	if err != nil {
		return err
	}
	if r.int64Only && major <= 1 && arg > math.MaxInt64 {
		return fmt.Errorf("CBOR integer is outside int64")
	}
	switch major {
	case 2, 3:
		if arg > uint64(len(r.data)) {
			return fmt.Errorf("truncated CBOR")
		}
		if major == 3 && !utf8.Valid(r.data[:arg]) {
			return fmt.Errorf("CBOR text is not UTF-8")
		}
		r.data = r.data[arg:]
	case 4:
		if err := r.count(arg); err != nil {
			return err
		}
		for range arg {
			if err := r.item(depth + 1); err != nil {
				return err
			}
		}
	case 5:
		return r.entries(depth, arg, nil)
	case 6:
		if !r.opaque {
			return fmt.Errorf("CBOR tag is not allowed")
		}
		if !minimalBignum(arg, r.data) {
			return fmt.Errorf("CBOR bignum is not in its shortest form")
		}
		return r.item(depth + 1)
	case 7:
		if info := initial & 31; !r.opaque && (info < 20 || info == 23 || info == 24) {
			return fmt.Errorf("CBOR simple value is not allowed")
		}
	}
	return nil
}

func (r *strictReader) count(n uint64) error {
	if n > r.left {
		return fmt.Errorf("CBOR item holds too many elements")
	}
	r.left -= n
	return nil
}

// entries reads the count entries of a map at depth, passing each entry's
// encoded key and value to visit when there is one.
func (r *strictReader) entries(depth int, count uint64, visit func(key, value []byte) error) error {
	if err := r.count(count); err != nil {
		return err
	}
	var previous []byte
	seen := map[string]bool{}
	for range count {
		start := r.data
		if len(start) == 0 {
			return fmt.Errorf("truncated CBOR")
		}
		if major := start[0] >> 5; major != 0 && major != 1 && major != 3 {
			return fmt.Errorf("CBOR map key is not an integer or text")
		}
		if err := r.item(depth + 1); err != nil {
			return err
		}
		key := start[:len(start)-len(r.data)]
		if r.ordered && previous != nil && bytes.Compare(previous, key) >= 0 {
			return fmt.Errorf("CBOR map keys are not in deterministic order")
		}
		// Every argument is in its shortest form, so equal keys are equal bytes.
		if seen[string(key)] {
			return fmt.Errorf("CBOR map key is repeated")
		}
		seen[string(key)], previous = true, key
		valueStart := r.data
		opaque := r.opaque
		if depth == 0 && r.known != nil && key[0]>>5 == 3 {
			name := strictReader{data: key}
			if _, length, err := name.head(); err == nil && !r.known[string(name.data[:length])] {
				r.opaque = true
			}
		}
		err := r.item(depth + 1)
		r.opaque = opaque
		if err != nil {
			return err
		}
		if visit != nil {
			if err := visit(key, valueStart[:len(valueStart)-len(r.data)]); err != nil {
				return err
			}
		}
	}
	return nil
}
