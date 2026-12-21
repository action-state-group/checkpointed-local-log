package cll

import "fmt"

// Hash names the log hash of a log: the hash behind its MMR, and so the width
// of every entry, node and peak (32 bytes for SHA-256, 48 for SHA-384). It is
// a property of the log, chosen when the log is created and read from its
// store, never guessed from the width of a value. The empty Hash is SHA-256.
type Hash string

const (
	// HashSHA256 is the default log hash, MMR_SHA256.
	HashSHA256 Hash = "sha256"
	// HashSHA384 is the log hash of the CNSA 2.0 profile, MMR_SHA384.
	HashSHA384 Hash = "sha384"
)

// Normalize returns HashSHA256 for the empty Hash.
func (h Hash) Normalize() Hash {
	if h == "" {
		return HashSHA256
	}
	return h
}

// Valid reports whether h is a log hash this package knows (the empty Hash is
// SHA-256).
func (h Hash) Valid() bool {
	switch h.Normalize() {
	case HashSHA256, HashSHA384:
		return true
	}
	return false
}

// Width is the size in bytes of an entry, node and peak of a log of this hash:
// 32 for SHA-256 and 48 for SHA-384. It is 0 for a hash this package does not
// know.
func (h Hash) Width() int {
	switch h.Normalize() {
	case HashSHA256:
		return EntryBytes
	case HashSHA384:
		return 48
	}
	return 0
}

// ParseHash returns the Hash named by text ("sha256" or "sha384").
func ParseHash(text string) (Hash, error) {
	h := Hash(text)
	if h == "" || !h.Valid() {
		return "", fmt.Errorf("%w: unknown log hash %q: use \"sha256\" or \"sha384\"", ErrInvalid, text)
	}
	return h, nil
}

// UnsupportedHash is the error of a library or store that cannot handle a
// log of the hash found, naming it. It wraps ErrUnsupported.
func UnsupportedHash(found Hash, reason string) error {
	return fmt.Errorf("%w: log hash %q: %s", ErrUnsupported, found.Normalize(), reason)
}

// Canonical is the form a State keeps: empty for SHA-256, so a SHA-256 log's
// state is what it was before log hashes existed, and the name otherwise.
func (h Hash) Canonical() Hash {
	if h.Normalize() == HashSHA256 {
		return ""
	}
	return h
}

// LogHash is the log hash of a State, SHA-256 when its Hash is empty.
func (s State) LogHash() Hash { return s.Hash.Normalize() }
