package mmr

import (
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"fmt"
	"hash"
)

// Hash is the hash H of a log: the function behind its leaf values, interior
// nodes and bagged root, and so the width of every node value (32 bytes for
// MMR_SHA256, 48 for MMR_SHA384). It is chosen when a log is created and
// read from its store, never guessed. The zero Hash is not valid.
type Hash struct {
	// name is "sha256" or "sha384"; everything else follows from it, so a Hash
	// compares with == and reflect.DeepEqual.
	name string
}

var (
	// SHA256 is MMR_SHA256, the default log hash.
	SHA256 = Hash{name: "sha256"}
	// SHA384 is MMR_SHA384, the log hash of the CNSA 2.0 profile.
	SHA384 = Hash{name: "sha384"}
)

// ParseHash returns the Hash with the given name ("sha256" or "sha384").
func ParseHash(name string) (Hash, error) {
	switch name {
	case SHA256.name:
		return SHA256, nil
	case SHA384.name:
		return SHA384, nil
	}
	return Hash{}, fmt.Errorf("unknown MMR hash %q: use \"sha256\" or \"sha384\"", name)
}

// Name is "sha256" or "sha384".
func (h Hash) Name() string { return h.name }

// Size is the width of a node value, an entry and a peak, in bytes.
func (h Hash) Size() int {
	switch h.norm().name {
	case SHA256.name:
		return sha256.Size
	case SHA384.name:
		return sha512.Size384
	}
	return 0
}

// Valid reports whether h is SHA256 or SHA384.
func (h Hash) Valid() bool { return h.name == SHA256.name || h.name == SHA384.name }

func (h Hash) String() string {
	if !h.Valid() {
		return "invalid"
	}
	return h.name
}

func (h Hash) newHash() hash.Hash {
	if h.norm().name == SHA384.name {
		return sha512.New384()
	}
	return sha256.New()
}

// positional is whether a leaf is the -01 positional leaf
// H(0x00 || be64(index+1) || H("") || entry), which MMR_SHA384 uses alone.
// MMR_SHA256 logs keep their leaf H(0x00 || entry).
func (h Hash) positional() bool { return h.norm().name == SHA384.name }

// norm makes the zero Hash SHA-256, so a zero mmr.Tree is the SHA-256 tree it
// always was. Valid is still false for it: constructors take a named Hash.
func (h Hash) norm() Hash {
	if h.name == "" {
		return SHA256
	}
	return h
}

func (h Hash) sum(parts ...[]byte) []byte {
	hasher := h.newHash()
	for _, part := range parts {
		hasher.Write(part)
	}
	return hasher.Sum(nil)
}

// entryLeaf is the leaf value of an entry appended at node index, H's own
// leaf: the -01 positional leaf for MMR_SHA384, H(0x00 || entry) for
// MMR_SHA256.
func (h Hash) entryLeaf(index uint64, entry []byte) []byte {
	if !h.positional() {
		return h.sum([]byte{0}, entry)
	}
	var position [8]byte
	binary.BigEndian.PutUint64(position[:], index+1)
	return h.sum([]byte{0}, position[:], h.sum(nil), entry)
}

func (h Hash) interior(left, right []byte, position uint64) []byte {
	var encoded [8]byte
	binary.BigEndian.PutUint64(encoded[:], position+1)
	return h.sum(encoded[:], left, right)
}
