// SPDX-License-Identifier: Apache-2.0

package checkpoint

import (
	"encoding/binary"
	"fmt"
	"math"
)

// The encoding and resource limits every library applies to each separately
// decoded CBOR object of a current-form checkpoint.
const (
	wire02MaxDepth = 16
	wire02MaxItems = 10000 // array elements plus map entries, all levels together
)

// wire02Check refuses data unless it is one CBOR item with definite lengths,
// every integer, tag and length in its shortest form, integers from -2^63 (any
// CBOR integer in a claim the verifier does not read), no
// simple value but false, true and null (floats are allowed), at most
// wire02MaxDepth levels and wire02MaxItems elements, and no tag but an outer
// 18 when tagged.
func wire02Check(data []byte, tagged bool) error {
	left := uint64(wire02MaxItems)
	rest, err := wire02Item(data, 0, tagged, false, &left)
	if err == nil && len(rest) != 0 {
		err = fmt.Errorf("trailing bytes after the CBOR item")
	}
	return err
}

func wire02Item(data []byte, depth int, tagged, opaque bool, left *uint64) ([]byte, error) {
	if depth > wire02MaxDepth {
		return nil, fmt.Errorf("CBOR nested too deeply")
	}
	if len(data) == 0 {
		return nil, fmt.Errorf("truncated CBOR")
	}
	major, info := data[0]>>5, data[0]&31
	data = data[1:]
	if major == 7 {
		width := 0
		switch {
		case info >= 20 && info <= 22:
		case opaque && (info < 20 || info == 23):
		case opaque && info == 24:
			// An extended simple value holds 32 to 255 (RFC 8949 Section 3.3).
			if len(data) < 1 {
				return nil, fmt.Errorf("truncated CBOR")
			}
			if data[0] < 32 {
				return nil, fmt.Errorf("CBOR simple value is not in its shortest form")
			}
			width = 1
		case info >= 25 && info <= 27:
			width = 1 << (info - 24)
		default:
			return nil, fmt.Errorf("CBOR simple value is not allowed")
		}
		if len(data) < width {
			return nil, fmt.Errorf("truncated CBOR")
		}
		if info >= 25 {
			var wide [8]byte
			copy(wide[8-width:], data[:width])
			if !shortestFloat(width, binary.BigEndian.Uint64(wide[:])) {
				return nil, fmt.Errorf("CBOR float is not in its shortest form")
			}
		}
		return data[width:], nil
	}
	arg := uint64(info)
	if info >= 24 {
		if info > 27 {
			return nil, fmt.Errorf("indefinite or reserved CBOR length")
		}
		width := 1 << (info - 24)
		if len(data) < width {
			return nil, fmt.Errorf("truncated CBOR")
		}
		var wide [8]byte
		copy(wide[8-width:], data[:width])
		arg, data = binary.BigEndian.Uint64(wide[:]), data[width:]
		if arg < [4]uint64{24, 1 << 8, 1 << 16, 1 << 32}[info-24] {
			return nil, fmt.Errorf("CBOR argument is not in its shortest form")
		}
	}
	switch major {
	case 1:
		if arg > math.MaxInt64 && !opaque {
			return nil, fmt.Errorf("CBOR integer is below -2^63")
		}
	case 2, 3:
		if arg > uint64(len(data)) {
			return nil, fmt.Errorf("truncated CBOR")
		}
		return data[arg:], nil
	case 4, 5:
		if arg > *left {
			return nil, fmt.Errorf("CBOR item holds too many elements")
		}
		*left -= arg
		if major == 5 {
			arg *= 2
		}
		for ; arg > 0; arg-- {
			var err error
			if data, err = wire02Item(data, depth+1, false, opaque, left); err != nil {
				return nil, err
			}
		}
	case 6:
		if opaque {
			if !minimalBignum(arg, data) {
				return nil, fmt.Errorf("CBOR bignum is not in its shortest form")
			}
			return wire02Item(data, depth+1, false, opaque, left)
		}
		if !tagged || depth != 0 || arg != 18 {
			return nil, fmt.Errorf("CBOR tag is not allowed")
		}
		return wire02Item(data, depth+1, false, opaque, left)
	}
	return data, nil
}
