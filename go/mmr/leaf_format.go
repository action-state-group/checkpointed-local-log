// SPDX-License-Identifier: Apache-2.0

package mmr

import (
	"bytes"
	"crypto/sha256"
	"fmt"
)

// LeafFormat names how a CLL entry becomes the leaf value appended to the MMR.
// A log has one leaf format for its whole life: every leaf of an existing log
// is computed the way its first leaf was. MMR_SHA384 logs are always
// LeafFormatMMR01; only MMR_SHA256 logs have a choice.
type LeafFormat string

const (
	// LeafFormatMMR01 is the leaf of CLL -03 and later: the leaf_value of
	// draft-ietf-scitt-receipts-mmr-profile-01 with the entry as entry-digest
	// and empty ts-leaf-data, SHA-256(0x00 || be64(pos+1) || SHA-256("") ||
	// entry), where pos is the MMR node index the leaf occupies.
	LeafFormatMMR01 LeafFormat = "mmr-profile-01"
	// LeafFormatCLL02 is the leaf of CLL -02 and earlier, SHA-256(0x00 ||
	// entry). Logs written before the -01 leaf became the default use it, and
	// keep using it.
	LeafFormatCLL02 LeafFormat = "cll-02"
	// DefaultLeafFormat is the format a new log is written in.
	DefaultLeafFormat = LeafFormatMMR01
)

// orDefault maps the zero value to DefaultLeafFormat.
func (f LeafFormat) orDefault() LeafFormat {
	if f == "" {
		return DefaultLeafFormat
	}
	return f
}

// Validate reports an error unless f is LeafFormatMMR01 or LeafFormatCLL02.
// The zero value is not valid here; callers that accept it as "the default"
// map it first.
func (f LeafFormat) Validate() error {
	switch f {
	case LeafFormatMMR01, LeafFormatCLL02:
		return nil
	default:
		return fmt.Errorf("unknown CLL leaf format %q", string(f))
	}
}

// defaultLeafFormat is the format of a new log of the hash h: an MMR_SHA384
// log has the -01 leaf only, whatever DefaultLeafFormat says.
func (h Hash) defaultLeafFormat() LeafFormat {
	if h.norm() == SHA384 {
		return LeafFormatMMR01
	}
	return DefaultLeafFormat
}

// unnamedVerifyLeafFormat is the format a verifier checks a proof under when
// its caller names none. For MMR_SHA256 it is LeafFormatCLL02, not the
// DefaultLeafFormat writers use: callers written before the -01 leaf became
// the writers' default verify existing logs without naming a format, and keep
// doing so. An MMR_SHA384 log has the -01 leaf only.
func (h Hash) unnamedVerifyLeafFormat() LeafFormat {
	if h.norm() == SHA384 {
		return LeafFormatMMR01
	}
	return LeafFormatCLL02
}

// orUnnamedVerify maps the zero value to unnamedVerifyLeafFormat.
func (f LeafFormat) orUnnamedVerify(h Hash) LeafFormat {
	if f == "" {
		return h.unnamedVerifyLeafFormat()
	}
	return f
}

// Leaf returns the MMR_SHA256 leaf value of the 32-byte entry when it
// occupies MMR node index pos. The zero LeafFormat means DefaultLeafFormat.
// LeafFormatCLL02 ignores pos.
func (f LeafFormat) Leaf(pos uint64, entry []byte) ([]byte, error) {
	return f.leaf(SHA256, pos, entry)
}

// leaf is Leaf for a log of the hash h. An MMR_SHA384 log has the -01 leaf
// only, so LeafFormatCLL02 is an error for it.
func (f LeafFormat) leaf(h Hash, pos uint64, entry []byte) ([]byte, error) {
	h = h.norm() // a zero Tree is a SHA-256 tree
	if len(entry) != h.Size() {
		return nil, fmt.Errorf("CLL leaf value must be exactly %d bytes (%s)", h.Size(), h)
	}
	switch f.orDefault() {
	case LeafFormatMMR01:
		return LeafValueWith(h, pos, nil, entry)
	case LeafFormatCLL02:
		if h.norm() != SHA256 {
			return nil, fmt.Errorf("a %s log has no %q leaf", h, LeafFormatCLL02)
		}
		return h.sum([]byte{0}, entry), nil
	default:
		return nil, f.Validate()
	}
}

// DetectLeafFormat returns the format a log was written in, from its first
// node (node0, the leaf at index 0) and its first entry (entry1): the format
// whose leaf of entry1 at index 0 equals node0. It returns an error when
// neither does. The two formats' pre-images differ in length (73 and 33
// bytes), so both cannot match without a SHA-256 collision.
func DetectLeafFormat(node0, entry1 []byte) (LeafFormat, error) {
	if len(node0) != sha256.Size || len(entry1) != sha256.Size {
		return "", fmt.Errorf("leaf 0 and entry 1 must be %d bytes", hashSize)
	}
	for _, format := range []LeafFormat{LeafFormatMMR01, LeafFormatCLL02} {
		leaf, err := format.Leaf(0, entry1)
		if err != nil {
			return "", err
		}
		if bytes.Equal(leaf, node0) {
			return format, nil
		}
	}
	return "", fmt.Errorf("MMR leaf 0 is not entry 1 under any known leaf format")
}
