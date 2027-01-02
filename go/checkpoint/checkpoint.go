package checkpoint

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/bits"
	"regexp"
	"time"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/action-state-group/checkpointed-local-log/go/cll"
	"github.com/action-state-group/checkpointed-local-log/go/internal/ed25519strict"
	"github.com/action-state-group/checkpointed-local-log/go/mmr"
	"github.com/fxamacker/cbor/v2"
	"github.com/veraison/go-cose"
)

// MaxEncodedBytes bounds canonical checkpoint signing bodies and signed
// records. For a signed statement it is this implementation's limit, the same
// in every library, not a rule of the draft.
const MaxEncodedBytes = 64 << 10

// Payload is the canonical checkpoint signing body.
type Payload struct {
	LogID     string
	KeyID     string
	MMRSize   uint64
	Root      string
	PrevSize  uint64
	PrevRoot  string
	Timestamp time.Time
	// hash is the log hash whose root widths the payload follows; the zero
	// value is MMR_SHA256. Set it with WithHash.
	hash mmr.Hash
}

// WithHash returns p as the payload of a log of the hash h: its root and
// prev_root are h.Size() bytes of hex. A Payload is MMR_SHA256 by default.
func (p Payload) WithHash(h mmr.Hash) Payload {
	p.hash = h
	return p
}

func (p Payload) hashOrDefault() mmr.Hash {
	if !p.hash.Valid() {
		return mmr.SHA256
	}
	return p.hash
}

// recordWire is the exact JSON developer projection authenticated by the COSE
// checkpoint claims.
type recordWire struct {
	Version   uint64 `json:"v"`
	Kind      string `json:"kind"`
	LogID     string `json:"log_id"`
	MMRSize   uint64 `json:"mmr_size"`
	Root      string `json:"root"`
	PrevSize  uint64 `json:"prev_size"`
	PrevRoot  string `json:"prev_root"`
	KeyID     string `json:"key_id"`
	Timestamp string `json:"timestamp"`
}

// ParsePayload accepts only this profile's exact canonical JSON projection.
func ParsePayload(data []byte) (Payload, error) {
	return ParsePayloadWith(mmr.SHA256, data)
}

// ParsePayloadWith is ParsePayload for a log of the hash h.
func ParsePayloadWith(h mmr.Hash, data []byte) (Payload, error) {
	if len(data) == 0 || len(data) > MaxEncodedBytes {
		return Payload{}, fmt.Errorf("checkpoint payload size is invalid")
	}
	var wire recordWire
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&wire); err != nil {
		return Payload{}, fmt.Errorf("decode checkpoint payload: %w", err)
	}
	if wire.Kind != "mmr_checkpoint" || wire.Version != 1 {
		return Payload{}, fmt.Errorf("checkpoint profile fields are invalid")
	}
	timestamp, err := time.Parse(time.RFC3339Nano, wire.Timestamp)
	if err != nil {
		return Payload{}, fmt.Errorf("checkpoint timestamp is invalid: %w", err)
	}
	payload := Payload{LogID: wire.LogID, KeyID: wire.KeyID, MMRSize: wire.MMRSize, Root: wire.Root, PrevSize: wire.PrevSize, PrevRoot: wire.PrevRoot, Timestamp: timestamp, hash: h}
	canonical, err := payload.CanonicalJSON()
	if err != nil || !bytes.Equal(canonical, data) {
		return Payload{}, fmt.Errorf("checkpoint payload is not canonical")
	}
	return payload, nil
}

func (p Payload) CanonicalJSON() ([]byte, error) {
	fields, err := p.canonicalFields(false)
	if err != nil {
		return nil, err
	}
	return json.Marshal(fields)
}

type canonicalProjection struct {
	KeyID     string `json:"key_id"`
	Kind      string `json:"kind"`
	LogID     string `json:"log_id"`
	MMRSize   uint64 `json:"mmr_size"`
	PrevRoot  string `json:"prev_root"`
	PrevSize  uint64 `json:"prev_size"`
	Root      string `json:"root"`
	Timestamp string `json:"timestamp"`
	Version   uint64 `json:"v"`
}

// validLogID is the rule for a payload's log ID. One read from the wire is the
// signed iss: a verifier rejects no checkpoint for its characters (draft -06),
// so any non-empty text is read. One this package signs stays within
// cll.ValidateIdentifier.
func validLogID(id string, read bool) bool {
	if read {
		return id != "" && utf8.ValidString(id)
	}
	return cll.ValidateIdentifier(id) == nil
}

// logIDOf names the log of a checkpoint from its signed iss and sub. Writers
// sign sub equal to iss. Ed25519 checkpoints signed before -02 carry
// "<iss>#<size>", which names the same log. Any other sub is another log of the
// same issuer.
func logIDOf(issuer, subject string, size uint64, isEdDSA bool) string {
	if subject == issuer || (isEdDSA && subject == fmt.Sprintf("%s#%d", issuer, size)) {
		return issuer
	}
	return issuer + "\x1f" + subject
}

// canonicalFields validates the payload and returns its signing projection.
// allowEmpty admits the empty log (MMRSize 0), which only a statement read
// from the wire can describe: signing a payload keeps refusing it, so Go
// never emits an empty-log checkpoint.
func (p Payload) canonicalFields(allowEmpty bool) (canonicalProjection, error) {
	h := p.hashOrDefault()
	key, keyErr := hex.DecodeString(p.KeyID)
	if !validLogID(p.LogID, allowEmpty) || keyErr != nil || (len(key) != sha256.Size && len(key) != sha512.Size384) || hex.EncodeToString(key) != p.KeyID || (p.MMRSize == 0 && !allowEmpty) || p.MMRSize > cll.MaxPortableInteger || p.PrevSize > cll.MaxPortableInteger || len(p.Root) != 2*h.Size() {
		return canonicalProjection{}, fmt.Errorf("invalid checkpoint payload")
	}
	// CLL -02 check 7: a checkpoint whose log did not grow (prev_size ==
	// log_size) repeats its predecessor's root.
	if p.PrevSize > p.MMRSize || (p.PrevSize == 0) != (p.PrevRoot == "") || (p.PrevSize == p.MMRSize && p.MMRSize > 0 && p.PrevRoot != p.Root) {
		return canonicalProjection{}, fmt.Errorf("invalid checkpoint predecessor")
	}
	if _, err := hex.DecodeString(p.Root); err != nil || p.Root != string(bytes.ToLower([]byte(p.Root))) {
		return canonicalProjection{}, fmt.Errorf("invalid checkpoint root")
	}
	if p.PrevRoot != "" {
		if decoded, err := hex.DecodeString(p.PrevRoot); err != nil || len(decoded) != h.Size() || p.PrevRoot != string(bytes.ToLower([]byte(p.PrevRoot))) {
			return canonicalProjection{}, fmt.Errorf("invalid previous checkpoint root")
		}
	}
	timestamp, err := formatTimestamp(p.Timestamp)
	if err != nil {
		return canonicalProjection{}, err
	}
	return canonicalProjection{KeyID: p.KeyID, Kind: "mmr_checkpoint", LogID: p.LogID, MMRSize: p.MMRSize, PrevRoot: p.PrevRoot, PrevSize: p.PrevSize, Root: p.Root, Timestamp: timestamp, Version: 1}, nil
}

// formatTimestamp matches the checkpoint wire profile shared with TypeScript.
// Unlike persisted backend times, checkpoint timestamps retain sub-millisecond
// precision and omit an all-zero fraction.
func formatTimestamp(value time.Time) (string, error) {
	value = value.UTC()
	if value.Year() < 0 || value.Year() > 9999 {
		return "", fmt.Errorf("invalid checkpoint timestamp")
	}
	return value.Format(time.RFC3339Nano), nil
}

// Digest returns the SHA-256 digest of the canonical signing body.
func (p Payload) Digest() ([sha256.Size]byte, error) {
	body, err := p.CanonicalJSON()
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	return sha256.Sum256(body), nil
}

// DigestHex returns Digest as lowercase hexadecimal text.
func (p Payload) DigestHex() (string, error) {
	digest, err := p.Digest()
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(digest[:]), nil
}

// laterFormContentType is the content type a later checkpoint form states:
// "application/cll-checkpoint-v" and a whole number from 2.
var laterFormContentType = regexp.MustCompile(`^application/cll-checkpoint-v([2-9]|[1-9][0-9]+)$`)

var errContentType = errors.New("checkpoint COSE content type is invalid")

// laterFormError is errContentType for a later form, with the fields
// StatementOutcome finds a key by.
type laterFormError struct{ record Record }

func (laterFormError) Error() string { return errContentType.Error() }

func (laterFormError) Unwrap() error { return errContentType }

// ContentType is the canonical media type for CLL checkpoint COSE statements.
const ContentType = "application/cll-checkpoint+cbor"

const wireKind = "cll-checkpoint"

// Record is a verified-shape CLL checkpoint decoded from its COSE_Sign1 wire
// statement. Cadence is the optional declared maximum checkpoint interval in
// seconds. CadenceInvalid reports a cadence claim that is present but is not an
// unsigned integer up to 2^53-1: the checkpoint still reads, and a verifier
// counting Receipts counts none for it. NewPeaks and PrevPeaks are the ordered commitment accumulators.
type Record struct {
	Version uint64
	Kind    string
	// LogID names the log: the signed iss when the signed sub equals it (or has
	// the pre-02 form), otherwise iss, U+001F and sub. No character is refused,
	// so two logs can give one LogID: compare (Issuer, LogID).
	LogID string
	// Issuer is the signed iss. A trusted key is held for one log of it.
	Issuer   string
	MMRSize  uint64
	Root     string
	PrevSize uint64
	PrevRoot string
	KeyID    string
	// Alg is the COSE algorithm in the protected header: -8, -19, -49 or -50.
	Alg              int64
	Timestamp        time.Time
	Cadence          *uint64
	CadenceInvalid   bool
	NewPeaks         [][]byte
	PrevPeaks        [][]byte
	ConsistencyProof *mmr.ConsistencyProof
	statement        []byte
	// hash is the log hash the statement was read as (MMR_SHA256 unless
	// ParseRecordWith said otherwise).
	hash mmr.Hash
	// issuedAt is the signed issued_at text, which Timestamp may not keep:
	// the offset, trailing zeros and digits past the ninth.
	issuedAt string
	// signedIssuer and signedLog are the signed iss and the id of the signed
	// (iss, sub). Trust is checked against them, not against the exported
	// fields a caller may have changed.
	signedIssuer, signedLog string
	// earlierForm says the signed claims are in the draft -01 form.
	earlierForm bool
	// unordered says the record was read with the claims' key order ignored,
	// for OutcomeDetail: no verifier method accepts it.
	unordered bool
}

// ErrEarlierForm is what a default verifier returns for a checkpoint in the
// draft -01 claims form whose signature, claims and proof check out: draft -06
// does not define that form, so it is not reported verified. Its message is the
// sentence a reader is shown. VerifyEarlierFormSignature and
// VerifyEarlierFormSignatureWith read such a checkpoint.
var ErrEarlierForm = errors.New("This checkpoint is in the earlier form of draft -01. Its signature, its claims and any consistency proof it carries are valid, but it is not verified under the current checkpoint format.") //nolint:revive,staticcheck // a sentence shown to a reader

// EarlierForm reports whether the record was read from a statement in the
// draft -01 claims form.
func (r Record) EarlierForm() bool { return r.earlierForm }

var errUnordered = errors.New("checkpoint claims are not in deterministic key order")

// defaultForm is a verification result as a default verifier reports it.
func (r Record) defaultForm(err error) error {
	if err == nil && r.unordered {
		return errUnordered
	}
	if err == nil && r.earlierForm {
		return ErrEarlierForm
	}
	return err
}

// namedForm is a verification result as the read of the -01 form reports it.
func (r Record) namedForm(err error) error {
	if err == nil && r.unordered {
		return errUnordered
	}
	if err == nil && !r.earlierForm {
		return fmt.Errorf("the checkpoint is not in the draft -01 form")
	}
	return err
}

// Payload returns the JSON developer projection authenticated by the COSE
// statement's corresponding CLL claims.
func (r Record) Payload() Payload {
	return Payload{LogID: r.LogID, KeyID: r.KeyID, MMRSize: r.MMRSize, Root: r.Root, PrevSize: r.PrevSize, PrevRoot: r.PrevRoot, Timestamp: r.Timestamp, hash: r.hash}
}

// ParseRecord accepts only the canonical raw COSE_Sign1 checkpoint profile
// consumed by POST /checkpoints.
func ParseRecord(data []byte) (Record, error) {
	return parseRecord(mmr.SHA256, data, true)
}

// ParseRecordWith is ParseRecord for a checkpoint of a log of the hash h: its
// commitments hold h.Size()-byte peaks and its roots are bagged with h.
func ParseRecordWith(h mmr.Hash, data []byte) (Record, error) {
	if !h.Valid() {
		return Record{}, fmt.Errorf("checkpoint log hash is not set")
	}
	return parseRecord(h, data, true)
}

// unmarshalSign1 decodes a statement with the COSE library, which would
// interpret an unprotected header value (a countersignature label), so the
// library sees that header empty; see withEmptyUnprotected.
func unmarshalSign1(statement []byte, message *cose.Sign1Message) error {
	cosed, err := withEmptyUnprotected(statement)
	if err != nil {
		return err
	}
	return message.UnmarshalCBOR(cosed)
}

// EntryStatement is a signed checkpoint as a log entry: the statement with tag
// 18 kept, its unprotected header replaced by an empty map, and its protected
// header, payload and signature as received. The signature covers none of the
// unprotected header, so a witness countersignature or a Receipt added after
// registration does not change the entry. Its SHA-256 is the entry hash a
// Receipt binds (CCF profile -07 data-hash; MMR profile -01 section 4.1). It
// refuses a statement whose unprotected header is not well formed
// (checkUnprotectedHeader).
func EntryStatement(statement []byte) ([]byte, error) {
	return withEmptyUnprotected(statement)
}

// withEmptyUnprotected is the statement with its unprotected header replaced by
// an empty map, after checking that header as sent.
func withEmptyUnprotected(data []byte) ([]byte, error) {
	var parts []cbor.RawMessage
	if len(data) == 0 || data[0] != 0xd2 || cbor.Unmarshal(data[1:], &parts) != nil || len(parts) != 4 {
		return nil, fmt.Errorf("decode signed checkpoint COSE: not a tagged COSE_Sign1")
	}
	if err := checkUnprotectedHeader(parts[1]); err != nil {
		return nil, fmt.Errorf("checkpoint unprotected header: %w", err)
	}
	start := len(data) - len(parts[1]) - len(parts[2]) - len(parts[3])
	out := append([]byte(nil), data[:start]...)
	out = append(out, 0xa0)
	return append(out, data[start+len(parts[1]):]...), nil
}

// parseRecord is ParseRecord; ordered false drops only the key order of the
// claims map (StatementOutcome uses it to name that fault).
func parseRecord(h mmr.Hash, data []byte, ordered bool) (Record, error) {
	if len(data) == 0 || len(data) > MaxEncodedBytes {
		return Record{}, fmt.Errorf("signed checkpoint size is invalid")
	}
	// The unprotected header is not signed, so nothing in it is read or
	// reported, and the draft lets it carry a witness countersignature. The
	// COSE library would interpret its values (a countersignature label), so
	// it is checked as sent and the library sees an empty one.
	cosed, err := withEmptyUnprotected(data)
	if err != nil {
		return Record{}, err
	}
	var message cose.Sign1Message
	if err := message.UnmarshalCBOR(cosed); err != nil {
		return Record{}, fmt.Errorf("decode signed checkpoint COSE: %w", err)
	}
	reencoded, err := message.MarshalCBOR()
	if err != nil || !bytes.Equal(reencoded, cosed) {
		return Record{}, fmt.Errorf("signed checkpoint COSE is not canonical")
	}
	// The protected header is strictly encoded, in every library and with or
	// without a key list, in any map order; this also bounds how many labels
	// crit lists.
	var protected []byte
	if err := cbor.Unmarshal(message.Headers.RawProtected, &protected); err != nil {
		return Record{}, fmt.Errorf("decode checkpoint protected header: %w", err)
	}
	if err := checkProtectedHeader(protected); err != nil {
		return Record{}, fmt.Errorf("checkpoint protected header: %w", err)
	}
	// The re-encoding above copies both header slots as they were sent, so
	// their own heads are checked here: each is in its shortest form.
	shortest, err := canonicalCBOR.Marshal(protected)
	if err != nil || !bytes.Equal(shortest, message.Headers.RawProtected) {
		return Record{}, fmt.Errorf("signed checkpoint COSE is not canonical")
	}
	// alg, content type, kid and CWT claims are read, each checked below, and
	// optionally a crit that names only those. A header this verifier does not
	// read is ignored (RFC 9052 Section 3.1).
	// IV and Partial IV belong to encryption. The COSE decoder has already
	// refused countersignature headers and a malformed typ (16), as every
	// library does.
	_, iv := message.Headers.Protected[cose.HeaderLabelIV]
	_, partialIV := message.Headers.Protected[cose.HeaderLabelPartialIV]
	if iv || partialIV || !understandsCritical(message.Headers.Protected) {
		return Record{}, fmt.Errorf("checkpoint COSE headers are invalid")
	}
	algorithm, err := message.Headers.Protected.Algorithm()
	isEdDSA := isEd25519(int64(algorithm))
	if err != nil || (!isEdDSA && int64(algorithm) != AlgMLDSA65 && int64(algorithm) != AlgMLDSA87) {
		return Record{}, fmt.Errorf("checkpoint COSE algorithm is invalid")
	}
	// The content type may be left out (draft -06 asks for none); one that is
	// stated is the checkpoint's.
	later := false
	if stated, present := message.Headers.Protected[cose.HeaderLabelContentType]; present {
		contentType, ok := stated.(string)
		later = ok && laterFormContentType.MatchString(contentType)
		if !later && (!ok || contentType != ContentType) {
			return Record{}, errContentType
		}
	}
	kid, ok := message.Headers.Protected[cose.HeaderLabelKeyID].([]byte)
	if !ok || !validKeyIDLength(int64(algorithm), len(kid)) {
		return Record{}, fmt.Errorf("checkpoint COSE key id is invalid")
	}
	// iss and sub are read; any other CWT claim is ignored (RFC 8392 Section 3).
	claims, err := protectedCWTClaims(message.Headers.Protected[cose.HeaderLabelCWTClaims])
	if err != nil {
		return Record{}, fmt.Errorf("checkpoint CWT claims are invalid")
	}
	issuer, issuerOK := claims[cose.CWTClaimIssuer].(string)
	subject, subjectOK := claims[cose.CWTClaimSubject].(string)
	if !issuerOK || !subjectOK || issuer == "" || subject == "" {
		return Record{}, fmt.Errorf("checkpoint CWT identity is invalid")
	}
	if later {
		// A later form's payload is not read: only what StatementOutcome
		// needs to find the key is returned, inside the error.
		if message.Payload == nil {
			return Record{}, errContentType
		}
		return Record{}, laterFormError{Record{
			KeyID: hex.EncodeToString(kid), Alg: int64(algorithm),
			signedIssuer: issuer, signedLog: logIDOf(issuer, subject, 0, false),
		}}
	}
	wire, newPeaks, prevPeaks, proof, err := readClaims(h, message.Payload, ordered)
	if err != nil {
		return Record{}, err
	}
	logID := logIDOf(issuer, subject, wire.LogSize, isEdDSA)
	timestamp, ok := parseIssuedAt(wire.IssuedAt)
	if !ok {
		return Record{}, fmt.Errorf("checkpoint timestamp is not an RFC 3339 date-time")
	}
	record := Record{
		Version: 1, Kind: "mmr_checkpoint", LogID: logID, Issuer: issuer, MMRSize: wire.LogSize,
		Root: hex.EncodeToString(rootFromPeaks(h, newPeaks)), PrevSize: wire.PrevSize,
		PrevRoot: hex.EncodeToString(rootFromPeaks(h, prevPeaks)), KeyID: hex.EncodeToString(kid), Alg: int64(algorithm),
		Timestamp: timestamp, issuedAt: wire.IssuedAt, NewPeaks: clonePeaks(newPeaks), PrevPeaks: clonePeaks(prevPeaks),
		statement: append([]byte(nil), data...), signedIssuer: issuer, signedLog: logID, hash: h,
		earlierForm: !isForm04(h, message.Payload), unordered: !ordered,
	}
	record.Cadence, record.CadenceInvalid = wire.Cadence, wire.cadenceInvalid
	record.ConsistencyProof = proof
	if record.PrevSize == 0 {
		// Zero bytes, not an encoded empty array.
		if len(wire.PrevCommitment) != 0 {
			return Record{}, fmt.Errorf("first checkpoint has a previous commitment")
		}
		record.PrevRoot = ""
	} else if len(record.PrevPeaks) == 0 {
		return Record{}, fmt.Errorf("checkpoint previous commitment is required")
	}
	if err := checkSizesAndPeaks(record.MMRSize, record.PrevSize, record.NewPeaks, record.PrevPeaks); err != nil {
		return Record{}, err
	}
	switch {
	case record.PrevSize == 0:
		if record.ConsistencyProof != nil {
			return Record{}, fmt.Errorf("first checkpoint cannot carry a consistency proof")
		}
	case record.PrevSize == record.MMRSize:
		if record.ConsistencyProof != nil {
			return Record{}, fmt.Errorf("checkpoint whose log did not grow cannot carry a consistency proof")
		}
		if !bytes.Equal(wire.Commitment, wire.PrevCommitment) {
			return Record{}, fmt.Errorf("checkpoint whose log did not grow must repeat its previous commitment")
		}
	case record.ConsistencyProof == nil ||
		record.ConsistencyProof.OldSize != record.PrevSize || record.ConsistencyProof.NewSize != record.MMRSize ||
		!mmr.VerifyConsistencyWith(
			h, rootFromPeaks(h, record.PrevPeaks), rootFromPeaks(h, record.NewPeaks), *record.ConsistencyProof,
		):
		return Record{}, fmt.Errorf("checkpoint consistency proof is invalid")
	}
	if _, err := record.Payload().canonicalFields(true); err != nil {
		return Record{}, err
	}
	return record, nil
}

// EntryHash returns the CT-log entry hash used by the checkpoint-only witness.
// It hashes issued_at as signed, as the other libraries do.
func (r Record) EntryHash() ([]byte, error) {
	body, err := r.signedJSON()
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256(body)
	entry := sha256.Sum256(digest[:])
	return entry[:], nil
}

// signedJSON is the signing body in the entry hash's JSON text, with the
// issued_at text that was signed. A caller that changed Timestamp gets the
// changed time.
func (r Record) signedJSON() ([]byte, error) {
	fields, err := r.signedFields()
	if err != nil {
		return nil, err
	}
	return entryHashJSON(fields)
}

// utcJSON is the signing body with issued_at in the UTC form this library
// writes, for a record read from the wire, which may be the empty log that a
// payload being signed cannot be.
func (r Record) utcJSON() ([]byte, error) {
	fields, err := r.Payload().canonicalFields(true)
	if err != nil {
		return nil, err
	}
	return entryHashJSON(fields)
}

// signedFields is the record's projection with issued_at as signed.
func (r Record) signedFields() (canonicalProjection, error) {
	fields, err := r.Payload().canonicalFields(true)
	if err != nil {
		return canonicalProjection{}, err
	}
	if signed, ok := parseIssuedAt(r.issuedAt); ok && signed.Equal(r.Timestamp) {
		fields.Timestamp = r.issuedAt
	}
	return fields, nil
}

// entryHashJSON is the JSON text the entry hash is taken over, the same in every
// library: keys sorted, no space between tokens, and ASCII only. A character
// outside U+0020 to U+007E is escaped (\b, \t, \n, \f, \r, or \uxxxx for each
// UTF-16 code unit); `&`, `<` and `>` are written as themselves. It is what
// Python's json.dumps(sort_keys=True, separators=(",", ":")) writes.
func entryHashJSON(fields canonicalProjection) ([]byte, error) {
	var text bytes.Buffer
	encoder := json.NewEncoder(&text)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(fields); err != nil {
		return nil, err
	}
	// Encode writes the other ASCII escapes already, and every character of
	// 0x7F and above is inside a string.
	out := make([]byte, 0, text.Len())
	for _, character := range string(bytes.TrimSuffix(text.Bytes(), []byte("\n"))) {
		switch {
		case character < 0x7f:
			out = append(out, byte(character))
		case character > 0xffff:
			high, low := utf16.EncodeRune(character)
			out = fmt.Appendf(out, `\u%04x\u%04x`, high, low)
		default:
			out = fmt.Appendf(out, `\u%04x`, character)
		}
	}
	return out, nil
}

// matchPayload reports whether payload is this record's signing body, with
// issued_at as signed or in the UTC form this library writes. That form holds
// at most nanoseconds, so it also matches a signed time with more fraction
// digits. The body may be in the entry hash's JSON text or as encoding/json
// writes it, which differ only for a log name read from the wire.
func (r Record) matchPayload(payload []byte) error {
	signed, err := r.signedFields()
	if err != nil {
		return err
	}
	utc, err := r.Payload().canonicalFields(true)
	if err != nil {
		return err
	}
	for _, fields := range []canonicalProjection{signed, utc} {
		for _, encode := range []func(canonicalProjection) ([]byte, error){
			entryHashJSON,
			func(f canonicalProjection) ([]byte, error) { return json.Marshal(f) },
		} {
			body, err := encode(fields)
			if err != nil {
				return err
			}
			if bytes.Equal(body, payload) {
				return nil
			}
		}
	}
	return fmt.Errorf("checkpoint payload mismatch")
}

// validKeyIDLength is the kid length -03 gives each algorithm: the raw
// 32-byte Ed25519 key for -8 and -19, and for the AKP algorithms the 32-byte SHA-256
// thumbprint, or under the CNSA 2.0 profile (ML-DSA-87 only) the 48-byte
// SHA-384 thumbprint.
func validKeyIDLength(alg int64, length int) bool {
	switch alg {
	case AlgEdDSA, AlgEd25519, AlgMLDSA65:
		return length == sha256.Size
	case AlgMLDSA87:
		return length == sha256.Size || length == sha512.Size384
	}
	return false
}

// namedVerifier is an Ed25519 verifier under whichever of its two COSE
// identifiers, -8 or -19, the statement names.
type namedVerifier struct {
	cose.Verifier
	alg cose.Algorithm
}

func (v namedVerifier) Algorithm() cose.Algorithm { return v.alg }

// isEd25519 reports whether alg names Ed25519: EdDSA (-8) or the fully
// specified -19.
func isEd25519(alg int64) bool { return alg == AlgEdDSA || alg == AlgEd25519 }

// VerifySignature checks the self-contained Ed25519 checkpoint signature. An
// ML-DSA record names its key only by thumbprint, so it needs
// VerifySignatureWith and a key the verifier already trusts.
func (r Record) VerifySignature() error {
	return r.defaultForm(r.verifySignature())
}

// VerifyEarlierFormSignature is the named read of a stored checkpoint in the
// draft -01 form, outside draft -06: VerifySignature for that form alone.
// ParseRecord has checked its claims and consistency proof.
func (r Record) VerifyEarlierFormSignature() error {
	return r.namedForm(r.verifySignature())
}

// verifySignature is VerifySignature for either claims form.
func (r Record) verifySignature() error {
	if !isEd25519(r.Alg) {
		return fmt.Errorf("checkpoint signature algorithm %d needs a trusted key", r.Alg)
	}
	// Ed25519 is the default profile's: its log is MMR_SHA256.
	if r.Payload().hashOrDefault() != mmr.SHA256 {
		return &SignatureError{Code: "commitment-length", Detail: "an Ed25519 key signs sha256 logs only"}
	}
	public, err := hex.DecodeString(r.KeyID)
	if err != nil || len(public) != ed25519.PublicKeySize {
		return fmt.Errorf("invalid checkpoint public key")
	}
	var message cose.Sign1Message
	if err := unmarshalSign1(r.statement, &message); err != nil {
		return fmt.Errorf("decode checkpoint signature: %w", err)
	}
	verifier := namedVerifier{Verifier: ed25519strict.NewVerifier(public), alg: cose.Algorithm(r.Alg)}
	if err := message.Verify(nil, verifier); err != nil {
		return fmt.Errorf("verify checkpoint signature: %w", err)
	}
	return nil
}

// VerifySignatureWith checks the signature against signer, the key and profile
// the caller trusts for this record's log, by the -03 rules of
// VerifySignatureProfile. A signer trusted for another log refuses.
func (r Record) VerifySignatureWith(signer TrustedSigner) error {
	return r.defaultForm(r.verifySignatureWith(signer))
}

// VerifyEarlierFormSignatureWith is VerifySignatureWith as the named read of
// the -01 form (see VerifyEarlierFormSignature).
func (r Record) VerifyEarlierFormSignatureWith(signer TrustedSigner) error {
	return r.namedForm(r.verifySignatureWith(signer))
}

// verifySignatureWith is VerifySignatureWith for either claims form.
func (r Record) verifySignatureWith(signer TrustedSigner) error {
	if signer.issuer != r.signedIssuer || signer.logID != r.signedLog || r.signedLog == "" {
		return sigErr("kid-mismatch")
	}
	if _, err := VerifySignatureProfile(r.statement, signer.key, signer.profile); err != nil {
		return err
	}
	// The profile fixes the log hash: a CNSA 2.0 checkpoint is over an
	// MMR_SHA384 log, so its peaks are 48 bytes (-05 check 4). The widths are
	// read from the signed statement, not from the exported peak fields a
	// caller may have changed.
	// A record read as one log hash is verified only under that hash's profile:
	// a default-profile key does not vouch for a 48-byte (CNSA 2.0) checkpoint.
	if r.Payload().hashOrDefault() != signer.profile.Hash() {
		return &SignatureError{Code: "commitment-length", Detail: fmt.Sprintf("the statement was read as a %s log, the signer's profile is %s", r.Payload().hashOrDefault(), signer.profile.Hash())}
	}
	if signer.profile != ProfileCNSA2 {
		return nil
	}
	signed, err := ParseRecordWith(signer.profile.Hash(), r.statement)
	if err != nil {
		return err
	}
	return CheckNodeValues(signer.profile, signed.NewPeaks, signed.PrevPeaks)
}

// Ed25519Signer emits checkpoint records whose key_id is the raw public key.
// It is this package's reference implementation of Signer (runner.go); a
// host may substitute another key custodian (HSM, KMS, ...) behind the same
// interface, mirroring the Rust cll crate's CheckpointSigner trait.
var _ Signer = (*Ed25519Signer)(nil)

type Ed25519Signer struct {
	private ed25519.PrivateKey
	public  ed25519.PublicKey
}

func NewEd25519Signer(private ed25519.PrivateKey) (*Ed25519Signer, error) {
	if len(private) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("Ed25519 private key is required")
	}
	public, ok := private.Public().(ed25519.PublicKey)
	if !ok {
		return nil, fmt.Errorf("derive Ed25519 public key")
	}
	return &Ed25519Signer{private: append(ed25519.PrivateKey(nil), private...), public: append(ed25519.PublicKey(nil), public...)}, nil
}

func (s *Ed25519Signer) KeyID() string { return hex.EncodeToString(s.public) }

func (s *Ed25519Signer) SignCheckpoint(ctx context.Context, payload []byte, newPeaks, prevPeaks [][]byte, proof *mmr.ConsistencyProof) ([]byte, error) {
	return s.signCheckpoint(ctx, payload, newPeaks, prevPeaks, proof, nil)
}

// SignCheckpointWithCadence signs a checkpoint carrying the producer's
// positive, portable maximum checkpoint interval in seconds.
func (s *Ed25519Signer) SignCheckpointWithCadence(ctx context.Context, payload []byte, newPeaks, prevPeaks [][]byte, proof *mmr.ConsistencyProof, cadence uint64) ([]byte, error) {
	return s.signCheckpoint(ctx, payload, newPeaks, prevPeaks, proof, &cadence)
}

// SignCheckpointLegacy signs a checkpoint in the draft -01 claim form: each
// commitment is a CBOR array of the peaks and the consistency proof a map. It
// is Python's checkpoint_to_cose(..., legacy=True), for a consumer that reads
// only -01 (the AAC interop profiles v0 to v2). The claims differ from
// SignCheckpoint's, and the statement names EdDSA (-8) where that writes -19;
// the checks are the same.
func (s *Ed25519Signer) SignCheckpointLegacy(ctx context.Context, payload []byte, newPeaks, prevPeaks [][]byte, proof *mmr.ConsistencyProof) ([]byte, error) {
	return s.signCheckpointForm(ctx, payload, newPeaks, prevPeaks, proof, nil, true)
}

// SignCheckpointLegacyWithCadence is SignCheckpointLegacy for a checkpoint
// carrying the producer's positive, portable maximum checkpoint interval in
// seconds.
func (s *Ed25519Signer) SignCheckpointLegacyWithCadence(ctx context.Context, payload []byte, newPeaks, prevPeaks [][]byte, proof *mmr.ConsistencyProof, cadence uint64) ([]byte, error) {
	return s.signCheckpointForm(ctx, payload, newPeaks, prevPeaks, proof, &cadence, true)
}

func (s *Ed25519Signer) signCheckpoint(ctx context.Context, payload []byte, newPeaks, prevPeaks [][]byte, proof *mmr.ConsistencyProof, cadence *uint64) ([]byte, error) {
	return s.signCheckpointForm(ctx, payload, newPeaks, prevPeaks, proof, cadence, false)
}

func (s *Ed25519Signer) signCheckpointForm(ctx context.Context, payload []byte, newPeaks, prevPeaks [][]byte, proof *mmr.ConsistencyProof, cadence *uint64, legacy bool) ([]byte, error) {
	signer, err := cose.NewSigner(cose.AlgorithmEdDSA, s.private)
	if err != nil {
		return nil, err
	}
	// The -01 form is for a consumer that reads nothing newer: it keeps EdDSA.
	if legacy {
		return signCheckpointCOSEForm(ctx, s, payload, newPeaks, prevPeaks, proof, cadence, cose.AlgorithmEdDSA, s.public, signer, legacy)
	}
	return signCheckpointCOSEForm(ctx, s, payload, newPeaks, prevPeaks, proof, cadence, algorithmEd25519, s.public, ed25519COSESigner{signer}, legacy)
}

// algorithmEd25519 is the fully specified Ed25519 (-19, RFC 9864). go-cose
// v1.3.0 knows Ed25519 only as EdDSA (-8), and its AlgorithmEd25519 is that.
const algorithmEd25519 = cose.Algorithm(AlgEd25519)

// ed25519COSESigner is go-cose's Ed25519 signer under the -19 identifier.
type ed25519COSESigner struct{ cose.Signer }

func (ed25519COSESigner) Algorithm() cose.Algorithm { return algorithmEd25519 }

// signCheckpointCOSE builds, signs and self-verifies one checkpoint
// COSE_Sign1 for a signer whose key_id is hex(kid). Ed25519Signer and
// MLDSASigner share it so both emit one header and claim layout.
func signCheckpointCOSE(ctx context.Context, verifier Signer, payload []byte, newPeaks, prevPeaks [][]byte, proof *mmr.ConsistencyProof, cadence *uint64, alg cose.Algorithm, kid []byte, signer cose.Signer) ([]byte, error) {
	return signCheckpointCOSEForm(ctx, verifier, payload, newPeaks, prevPeaks, proof, cadence, alg, kid, signer, false)
}

// signCheckpointCOSEForm is signCheckpointCOSE writing the draft -01 claims
// when legacy is set, the -04 claims otherwise.
func signCheckpointCOSEForm(ctx context.Context, verifier Signer, payload []byte, newPeaks, prevPeaks [][]byte, proof *mmr.ConsistencyProof, cadence *uint64, alg cose.Algorithm, kid []byte, signer cose.Signer, legacy bool) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// The signer's profile fixes the log hash: peaks of the other hash are
	// refused before the payload is read, as the signature profile's own
	// commitment-length check does for a statement.
	h := SignerHash(verifier)
	for _, peaks := range [][][]byte{newPeaks, prevPeaks} {
		for _, peak := range peaks {
			if len(peak) != h.Size() {
				return nil, &SignatureError{Code: "commitment-length", Detail: fmt.Sprintf("%s log peaks are %d bytes", h, h.Size())}
			}
		}
	}
	parsed, err := ParsePayloadWith(h, payload)
	if err != nil || parsed.KeyID != verifier.KeyID() {
		return nil, fmt.Errorf("checkpoint payload key does not match signer")
	}
	claims, err := encodeWireClaimsForm(parsed, newPeaks, prevPeaks, proof, cadence, legacy)
	if err != nil {
		return nil, err
	}
	message := cose.NewSign1Message()
	message.Headers.Protected.SetAlgorithm(alg)
	message.Headers.Protected[cose.HeaderLabelContentType] = ContentType
	message.Headers.Protected[cose.HeaderLabelKeyID] = append([]byte(nil), kid...)
	if _, err := message.Headers.Protected.SetCWTClaims(cose.CWTClaims{
		cose.CWTClaimIssuer: parsed.LogID, cose.CWTClaimSubject: parsed.LogID,
	}); err != nil {
		return nil, fmt.Errorf("set checkpoint CWT claims: %w", err)
	}
	message.Payload = claims
	if err := message.Sign(rand.Reader, nil, signer); err != nil {
		return nil, fmt.Errorf("sign checkpoint COSE: %w", err)
	}
	encoded, err := message.MarshalCBOR()
	if err != nil {
		return nil, fmt.Errorf("encode checkpoint COSE: %w", err)
	}
	// The legacy writer signs the -01 form, which checks out as ErrEarlierForm.
	if err := verifier.VerifyCheckpoint(payload, encoded); err != nil && !errors.Is(err, ErrEarlierForm) {
		return nil, fmt.Errorf("verify newly signed checkpoint: %w", err)
	}
	return encoded, nil
}

// Hash is MMR_SHA256: an Ed25519 signer is the default profile's.
func (s *Ed25519Signer) Hash() mmr.Hash { return mmr.SHA256 }

func (s *Ed25519Signer) VerifyCheckpoint(payload, statement []byte) error {
	record, err := ParseRecord(statement)
	if err != nil {
		return err
	}
	if err := record.matchPayload(payload); err != nil {
		return err
	}
	if record.KeyID != s.KeyID() {
		return fmt.Errorf("checkpoint payload mismatch")
	}
	return record.defaultForm(record.verifySignature())
}

// wireClaims is a checkpoint's claims as read from either wire form; the
// fields are the ones both forms share.
type wireClaims struct {
	LogSize        uint64
	PrevSize       uint64
	Commitment     []byte
	PrevCommitment []byte
	IssuedAt       string
	Cadence        *uint64
	cadenceInvalid bool
}

// emitClaims is the claims map of the draft -04 form (-04 "Checking a
// Checkpoint"): commitments are the peaks concatenated, tallest first, and the
// consistency proof is the MMR profile's, in a byte string. leaf_count is
// OPTIONAL and not written.
type emitClaims struct {
	Kind             string  `cbor:"kind"`
	LogSize          uint64  `cbor:"log_size"`
	Commitment       []byte  `cbor:"commitment"`
	PrevSize         uint64  `cbor:"prev_size"`
	PrevCommitment   []byte  `cbor:"prev_commitment"`
	IssuedAt         string  `cbor:"issued_at"`
	Cadence          *uint64 `cbor:"cadence,omitempty"`
	ConsistencyProof []byte  `cbor:"consistency_proof,omitempty"`
}

// wireClaims01 is the claims map of the -01 form, which stays readable so
// stored and pending checkpoints keep verifying.
type wireClaims01 struct {
	Kind             string  `cbor:"kind"`
	LogSize          uint64  `cbor:"log_size"`
	Commitment       []byte  `cbor:"commitment"`
	PrevSize         uint64  `cbor:"prev_size"`
	PrevCommitment   []byte  `cbor:"prev_commitment"`
	IssuedAt         string  `cbor:"issued_at"`
	LeafCount        *uint64 `cbor:"leaf_count,omitempty"`
	Cadence          *uint64 `cbor:"cadence,omitempty"`
	cadenceInvalid   bool
	ConsistencyProof *wireConsistencyProof `cbor:"consistency_proof,omitempty"`
}

type wireConsistencyProof struct {
	SizeA    uint64     `cbor:"size_a"`
	SizeB    uint64     `cbor:"size_b"`
	OldPeaks [][]byte   `cbor:"old_peaks"`
	Witness  [][][]byte `cbor:"witness"`
	NewPeaks [][]byte   `cbor:"new_peaks"`
}

var canonicalCBOR = func() cbor.EncMode {
	mode, err := cbor.CanonicalEncOptions().EncMode()
	if err != nil {
		panic(err)
	}
	return mode
}()

func encodeWireClaims(payload Payload, newPeaks, prevPeaks [][]byte, proof *mmr.ConsistencyProof, cadence *uint64) ([]byte, error) {
	return encodeWireClaimsForm(payload, newPeaks, prevPeaks, proof, cadence, false)
}

// encodeWireClaimsForm writes the -04 claims, or with legacy the -01 claims
// (each commitment a CBOR array of peaks, the proof a map; no leaf_count), as
// Python's legacy=True does. The checks are the same for both.
func encodeWireClaimsForm(payload Payload, newPeaks, prevPeaks [][]byte, proof *mmr.ConsistencyProof, cadence *uint64, legacy bool) ([]byte, error) {
	h := payload.hashOrDefault()
	if err := validatePeakCommitments(payload, newPeaks, prevPeaks); err != nil {
		return nil, err
	}
	if cadence != nil && (*cadence == 0 || *cadence > cll.MaxPortableInteger) {
		return nil, fmt.Errorf("checkpoint cadence must be a positive portable integer")
	}
	if err := checkSizesAndPeaks(payload.MMRSize, payload.PrevSize, newPeaks, prevPeaks); err != nil {
		return nil, err
	}
	if payload.PrevSize == 0 && proof != nil {
		return nil, fmt.Errorf("first checkpoint cannot carry a consistency proof")
	}
	if payload.PrevSize == payload.MMRSize {
		if proof != nil {
			return nil, fmt.Errorf("checkpoint whose log did not grow cannot carry a consistency proof")
		}
		if !equalPeaks(newPeaks, prevPeaks) {
			return nil, fmt.Errorf("checkpoint whose log did not grow must repeat its previous peaks")
		}
	} else if payload.PrevSize > 0 {
		if proof == nil || proof.OldSize != payload.PrevSize || proof.NewSize != payload.MMRSize || !mmr.VerifyConsistencyWith(
			h, rootFromPeaks(h, prevPeaks), rootFromPeaks(h, newPeaks), *proof,
		) {
			return nil, fmt.Errorf("checkpoint consistency proof is required and must bridge the declared checkpoints")
		}
	}
	commit := func(peaks [][]byte) ([]byte, error) {
		if legacy {
			return mmr.CommitmentObjectWith(h, peaks)
		}
		return bytes.Join(peaks, nil), nil
	}
	newCommitment, err := commit(newPeaks)
	if err != nil {
		return nil, err
	}
	previousCommitment := []byte{}
	if payload.PrevSize > 0 {
		if previousCommitment, err = commit(prevPeaks); err != nil {
			return nil, err
		}
	}
	timestamp, err := formatTimestamp(payload.Timestamp)
	if err != nil {
		return nil, err
	}
	if legacy {
		claims := wireClaims01{
			Kind: wireKind, LogSize: payload.MMRSize, Commitment: newCommitment,
			PrevSize: payload.PrevSize, PrevCommitment: previousCommitment,
			IssuedAt: timestamp, Cadence: cadence,
		}
		if proof != nil {
			// A peak the growth left unchanged has a nil path: the reader
			// refuses CBOR null, so each path is written as an array.
			claims.ConsistencyProof = &wireConsistencyProof{
				SizeA: proof.OldSize, SizeB: proof.NewSize, OldPeaks: clonePeaks(proof.OldPeaks),
				Witness: cloneWitness(proof.Witness), NewPeaks: clonePeaks(proof.NewPeaks),
			}
		}
		return canonicalCBOR.Marshal(claims)
	}
	claims := emitClaims{
		Kind: wireKind, LogSize: payload.MMRSize, Commitment: newCommitment,
		PrevSize: payload.PrevSize, PrevCommitment: previousCommitment,
		IssuedAt: timestamp, Cadence: cadence,
	}
	if proof != nil {
		// The profile's consistency-proof: [size-1, size-2, consistency-paths,
		// right-peaks]. The paths are the proof's witnesses, one per old peak,
		// and the right peaks the new peaks no path reaches.
		covered := wire02Covered(proof.OldSize, proof.NewSize)
		if covered > len(proof.NewPeaks) {
			return nil, fmt.Errorf("checkpoint consistency proof is invalid")
		}
		// cloneWitness turns a nil path (a peak the growth left unchanged has a
		// zero-step path) into an empty array, never CBOR null.
		paths := cloneWitness(proof.Witness)
		encoded, err := canonicalCBOR.Marshal([]any{proof.OldSize, proof.NewSize, paths, proof.NewPeaks[covered:]})
		if err != nil {
			return nil, err
		}
		claims.ConsistencyProof = encoded
	}
	return canonicalCBOR.Marshal(claims)
}

// knownClaims are the claims this library reads. -04 says a verifier ignores
// any other.
var knownClaims = []string{"kind", "log_size", "commitment", "prev_size", "prev_commitment", "issued_at", "leaf_count", "consistency_proof"}

// claimSet is the claims the reader treats as known (knownClaims and cadence):
// their values keep the strict encoding, while the value of any other claim
// may hold tags and simple values.
var claimSet = func() map[string]bool {
	set := map[string]bool{"cadence": true}
	for _, name := range knownClaims {
		set[name] = true
	}
	return set
}()

// decodeWireClaims reads a deterministically encoded claims map. The claims it
// knows must have exactly their own encoding; the others are ignored.
func decodeWireClaims(data []byte, ordered bool) (wireClaims01, error) {
	var claims wireClaims01
	entries, err := claimEntries(data, ordered)
	if err != nil {
		return wireClaims01{}, fmt.Errorf("decode checkpoint claims: %w", err)
	}
	known := map[string]cbor.RawMessage{}
	for _, name := range knownClaims {
		if value, ok := entries[name]; ok {
			known[name] = value
		}
	}
	if proof, ok := known["consistency_proof"]; ok && proof[0]>>5 == 5 {
		if known["consistency_proof"], err = knownProofMembers(proof, ordered); err != nil {
			return wireClaims01{}, fmt.Errorf("decode checkpoint claims: %w", err)
		}
	}
	encodedKnown, err := canonicalCBOR.Marshal(known)
	if err != nil {
		return wireClaims01{}, fmt.Errorf("decode checkpoint claims: %w", err)
	}
	options := cbor.DecOptions{DupMapKey: cbor.DupMapKeyEnforcedAPF, IndefLength: cbor.IndefLengthForbidden}
	mode, err := options.DecMode()
	if err != nil {
		return wireClaims01{}, err
	}
	if err := mode.Unmarshal(encodedKnown, &claims); err != nil {
		return wireClaims01{}, fmt.Errorf("decode checkpoint claims: %w", err)
	}
	encoded, err := canonicalCBOR.Marshal(claims)
	if err != nil || !bytes.Equal(encoded, encodedKnown) {
		return wireClaims01{}, fmt.Errorf("checkpoint claims are not canonical")
	}
	// A null prev_commitment decodes to nil and re-encodes as null, so the
	// comparison above does not catch it.
	if claims.Kind != wireKind || len(claims.Commitment) == 0 || claims.PrevCommitment == nil || claims.IssuedAt == "" {
		return wireClaims01{}, fmt.Errorf("checkpoint claims are invalid")
	}
	if value, ok := entries["cadence"]; ok {
		var cadence uint64
		// Major type 0 is an unsigned integer; a float, null or negative
		// integer is not one.
		if value[0]>>5 == 0 && mode.Unmarshal(value, &cadence) == nil && cadence <= cll.MaxPortableInteger {
			claims.Cadence = &cadence
		} else {
			claims.cadenceInvalid = true
		}
	}
	return claims, nil
}

// knownProofMembers re-encodes a consistency_proof map with only the members
// this library reads, each in its own bytes; any other member is ignored.
func knownProofMembers(proof []byte, ordered bool) (cbor.RawMessage, error) {
	members, err := textEntries(proof, false, ordered, nil)
	if err != nil {
		return nil, err
	}
	known := map[string]cbor.RawMessage{}
	for _, name := range []string{"size_a", "size_b", "old_peaks", "witness", "new_peaks"} {
		if value, ok := members[name]; ok {
			known[name] = value
		}
	}
	return canonicalCBOR.Marshal(known)
}

func decodeCommitment(h mmr.Hash, data []byte, name string) ([][]byte, error) {
	var peaks [][]byte
	options := cbor.DecOptions{DupMapKey: cbor.DupMapKeyEnforcedAPF, IndefLength: cbor.IndefLengthForbidden}
	mode, err := options.DecMode()
	if err != nil {
		return nil, err
	}
	if err := mode.Unmarshal(data, &peaks); err != nil {
		return nil, fmt.Errorf("decode checkpoint %s: %w", name, err)
	}
	for _, peak := range peaks {
		if len(peak) != h.Size() {
			return nil, &SignatureError{Code: "commitment-length", Detail: fmt.Sprintf("%s log peaks are %d bytes", h, h.Size())}
		}
	}
	encoded, err := mmr.CommitmentObjectWith(h, peaks)
	if err != nil || !bytes.Equal(encoded, data) {
		return nil, fmt.Errorf("checkpoint %s is not canonical", name)
	}
	return peaks, nil
}

func validatePeakCommitments(payload Payload, newPeaks, prevPeaks [][]byte) error {
	h := payload.hashOrDefault()
	if len(newPeaks) == 0 || hex.EncodeToString(rootFromPeaks(h, newPeaks)) != payload.Root {
		return fmt.Errorf("checkpoint peaks do not match root")
	}
	if payload.PrevSize == 0 {
		if len(prevPeaks) != 0 {
			return fmt.Errorf("first checkpoint cannot carry previous peaks")
		}
		return nil
	}
	if len(prevPeaks) == 0 || hex.EncodeToString(rootFromPeaks(h, prevPeaks)) != payload.PrevRoot {
		return fmt.Errorf("checkpoint previous peaks do not match root")
	}
	return nil
}

// checkSizesAndPeaks applies CLL -02 checks 3 and 4 to every checkpoint,
// including the ones that carry no consistency proof: both sizes are complete
// MMR sizes, prev_size does not exceed log_size, and each commitment holds
// exactly one peak per peak of its size.
func checkSizesAndPeaks(logSize, prevSize uint64, newPeaks, prevPeaks [][]byte) error {
	if logSize >= wire02SizeBound || prevSize >= wire02SizeBound {
		return fmt.Errorf("checkpoint size is not below 2^50")
	}
	leaves, logOK := mmr.LeafCount(logSize)
	prevLeaves, prevOK := mmr.LeafCount(prevSize)
	if !logOK || !prevOK || prevSize > logSize {
		return fmt.Errorf("checkpoint sizes are not complete MMR sizes in order")
	}
	if len(newPeaks) != bits.OnesCount64(leaves) || len(prevPeaks) != bits.OnesCount64(prevLeaves) {
		return fmt.Errorf("checkpoint commitment peak count does not match its size")
	}
	return nil
}

func equalPeaks(a, b [][]byte) bool {
	if len(a) != len(b) {
		return false
	}
	for index := range a {
		if !bytes.Equal(a[index], b[index]) {
			return false
		}
	}
	return true
}

func rootFromPeaks(h mmr.Hash, peaks [][]byte) []byte {
	return mmr.RootFromPeaksWith(h, peaks)
}

// SignerHash is the log hash a signer writes checkpoints for: its own Hash()
// when it has one, MMR_SHA256 otherwise.
func SignerHash(signer Signer) mmr.Hash {
	if hashed, ok := signer.(interface{ Hash() mmr.Hash }); ok {
		return hashed.Hash()
	}
	return mmr.SHA256
}

func clonePeaks(peaks [][]byte) [][]byte {
	cloned := make([][]byte, len(peaks))
	for index := range peaks {
		cloned[index] = append([]byte(nil), peaks[index]...)
	}
	return cloned
}

func cloneWitness(witness [][][]byte) [][][]byte {
	cloned := make([][][]byte, len(witness))
	for index := range witness {
		cloned[index] = clonePeaks(witness[index])
	}
	return cloned
}

// understandsCritical applies RFC 9052 Section 3.1: crit, when present, lists
// at least one label, each present in the header and one this verifier reads.
func understandsCritical(header cose.ProtectedHeader) bool {
	raw, present := header[cose.HeaderLabelCritical]
	if !present {
		return true
	}
	labels, ok := raw.([]any)
	if !ok || len(labels) == 0 {
		return false
	}
	for _, label := range labels {
		value, ok := label.(int64)
		if !ok || !understoodLabel(value) {
			return false
		}
		if _, listed := header[value]; !listed {
			return false
		}
	}
	return true
}

// understoodLabel reports whether label is alg, crit, content type, kid or CWT
// claims.
func understoodLabel(label int64) bool {
	return (label >= 1 && label <= 4) || label == 15
}

func protectedCWTClaims(value any) (cose.CWTClaims, error) {
	switch claims := value.(type) {
	case cose.CWTClaims:
		return claims, nil
	case map[any]any:
		return cose.CWTClaims(claims), nil
	default:
		return nil, fmt.Errorf("invalid CWT claims")
	}
}

// Config defines the entry-count and age checkpoint cadence thresholds.
type Config struct {
	CadenceEntries uint64
	CadenceAge     time.Duration
}

// DefaultConfig returns 100 entries and 15 minutes.
func DefaultConfig() Config {
	return Config{CadenceEntries: 100, CadenceAge: 15 * time.Minute}
}

func (c Config) Validate() error {
	if c.CadenceEntries == 0 || c.CadenceAge <= 0 {
		return fmt.Errorf("invalid checkpoint cadence")
	}
	return nil
}

func (c Config) Due(entries uint64, firstUncheckpointed, now time.Time) bool {
	if entries == 0 {
		return false
	}
	return entries >= c.CadenceEntries || !firstUncheckpointed.IsZero() && now.Sub(firstUncheckpointed) >= c.CadenceAge
}

// readClaims reads a checkpoint's claims in either wire form and returns them
// with the peaks of both commitments and the consistency proof (nil when the
// checkpoint carries none), in the library's own proof form. The form is
// chosen once (isForm04) and the statement is read as that form alone, with
// that form's checks: neither falls back to the other's rules.
func readClaims(h mmr.Hash, data []byte, ordered bool) (wireClaims, [][]byte, [][]byte, *mmr.ConsistencyProof, error) {
	if isForm04(h, data) {
		return readClaims04(h, data, ordered)
	}
	return readClaims01(h, data, ordered)
}

// isForm04 chooses the wire form of a claims map. A consistency_proof decides
// it: a byte string is -04, a map is -01. Without one the commitments decide:
// the statement is -01 only when each commitment is a canonical CBOR array of
// peaks and holds the peak count its size has. A -04 concatenation can also be
// a valid CBOR array (31 peaks make 1056 bytes, as 33 do), so the count for
// the declared size, not the first form that parses, picks the form. A map
// that cannot be read at all is left to the -01 reader to refuse.
func isForm04(h mmr.Hash, data []byte) bool {
	entries, err := claimEntries(data, false)
	if err != nil {
		return false
	}
	if proof := entries["consistency_proof"]; len(proof) > 0 {
		switch proof[0] >> 5 {
		case 2:
			return true
		case 5:
			return false
		}
	}
	var logSize, prevSize uint64
	var commitment, prevCommitment []byte
	if cbor.Unmarshal(entries["log_size"], &logSize) != nil || cbor.Unmarshal(entries["prev_size"], &prevSize) != nil ||
		cbor.Unmarshal(entries["commitment"], &commitment) != nil || cbor.Unmarshal(entries["prev_commitment"], &prevCommitment) != nil {
		return false
	}
	for index, c := range []struct {
		size       uint64
		commitment []byte
	}{{logSize, commitment}, {prevSize, prevCommitment}} {
		leaves, ok := mmr.LeafCount(c.size)
		if !ok {
			return false
		}
		if len(c.commitment) == 0 && leaves == 0 {
			// The empty log's commitment is zero bytes, which -01 cannot
			// carry (its empty array is h'80'), so it is -04's.
			if index == 0 {
				return true
			}
			continue
		}
		want := bits.OnesCount64(leaves)
		peaks, err := decodeCommitment(h, c.commitment, "commitment")
		switch {
		case err == nil && len(peaks) == want:
			// -01 for this commitment.
		case len(c.commitment) == h.Size()*want:
			return true
		case err != nil:
			// Neither form fits: a whole number of nodes of either log hash is
			// -04's shape, so that reader reports it (as commitment-length).
			return len(c.commitment) > 0 && (len(c.commitment)%32 == 0 || len(c.commitment)%48 == 0)
		default:
			return false
		}
	}
	return false
}

func readClaims01(h mmr.Hash, data []byte, ordered bool) (wireClaims, [][]byte, [][]byte, *mmr.ConsistencyProof, error) {
	wire, err := decodeWireClaims(data, ordered)
	if err != nil {
		return wireClaims{}, nil, nil, nil, err
	}
	newPeaks, err := decodeCommitment(h, wire.Commitment, "commitment")
	if err != nil {
		return wireClaims{}, nil, nil, nil, err
	}
	prevPeaks := [][]byte{}
	if len(wire.PrevCommitment) > 0 {
		prevPeaks, err = decodeCommitment(h, wire.PrevCommitment, "previous commitment")
		if err != nil {
			return wireClaims{}, nil, nil, nil, err
		}
	}
	// A leaf_count, when present, is the leaf count of log_size, as in -04.
	if wire.LeafCount != nil {
		if leaves, _ := mmr.LeafCount(wire.LogSize); *wire.LeafCount != leaves {
			return wireClaims{}, nil, nil, nil, fmt.Errorf("checkpoint leaf_count is invalid")
		}
	}
	var proof *mmr.ConsistencyProof
	if wire.ConsistencyProof != nil {
		// An empty path is an empty array; cloneWitness would read null as one.
		for _, path := range wire.ConsistencyProof.Witness {
			if path == nil {
				return wireClaims{}, nil, nil, nil, fmt.Errorf("checkpoint consistency proof is invalid")
			}
		}
		proof = &mmr.ConsistencyProof{
			V:       1,
			Kind:    "consistency",
			OldSize: wire.ConsistencyProof.SizeA, NewSize: wire.ConsistencyProof.SizeB,
			OldPeaks: clonePeaks(wire.ConsistencyProof.OldPeaks),
			Witness:  cloneWitness(wire.ConsistencyProof.Witness),
			NewPeaks: clonePeaks(wire.ConsistencyProof.NewPeaks),
		}
	}
	return wireClaims{
		LogSize: wire.LogSize, PrevSize: wire.PrevSize, Commitment: wire.Commitment,
		PrevCommitment: wire.PrevCommitment, IssuedAt: wire.IssuedAt, Cadence: wire.Cadence,
		cadenceInvalid: wire.cadenceInvalid,
	}, newPeaks, prevPeaks, proof, nil
}

// wireClaims04 is the claims map of the -04 form as decoded; Cadence is read
// apart, as in the -01 form.
type wireClaims04 struct {
	Kind             string  `cbor:"kind"`
	LogSize          uint64  `cbor:"log_size"`
	Commitment       []byte  `cbor:"commitment"`
	PrevSize         uint64  `cbor:"prev_size"`
	PrevCommitment   []byte  `cbor:"prev_commitment"`
	IssuedAt         string  `cbor:"issued_at"`
	LeafCount        *uint64 `cbor:"leaf_count,omitempty"`
	ConsistencyProof []byte  `cbor:"consistency_proof,omitempty"`
}

var knownClaims04 = []string{"kind", "log_size", "commitment", "prev_size", "prev_commitment", "issued_at", "leaf_count", "consistency_proof"}

var claimSet04 = func() map[string]bool {
	set := map[string]bool{"cadence": true}
	for _, name := range knownClaims04 {
		set[name] = true
	}
	return set
}()

// readClaims04 reads the claims of the draft -04 form: the commitments are the
// peaks concatenated, each h.Size() bytes, and a consistency_proof is a byte
// string holding [size-1, size-2, consistency-paths, right-peaks].
func readClaims04(h mmr.Hash, data []byte, ordered bool) (wireClaims, [][]byte, [][]byte, *mmr.ConsistencyProof, error) {
	fail := func(format string, args ...any) (wireClaims, [][]byte, [][]byte, *mmr.ConsistencyProof, error) {
		return wireClaims{}, nil, nil, nil, fmt.Errorf(format, args...)
	}
	entries, err := textEntries(data, true, ordered, claimSet04)
	if err != nil {
		return fail("decode checkpoint claims: %w", err)
	}
	known := map[string]cbor.RawMessage{}
	for _, name := range knownClaims04 {
		if value, ok := entries[name]; ok {
			known[name] = value
		}
	}
	encodedKnown, err := canonicalCBOR.Marshal(known)
	if err != nil {
		return fail("decode checkpoint claims: %w", err)
	}
	options := cbor.DecOptions{DupMapKey: cbor.DupMapKeyEnforcedAPF, IndefLength: cbor.IndefLengthForbidden}
	mode, err := options.DecMode()
	if err != nil {
		return wireClaims{}, nil, nil, nil, err
	}
	var claims wireClaims04
	if err := mode.Unmarshal(encodedKnown, &claims); err != nil {
		return fail("decode checkpoint claims: %w", err)
	}
	// Re-encoding catches a value the decoder converted, such as an array of
	// integers read as a byte string.
	encoded, err := canonicalCBOR.Marshal(claims)
	if err != nil || !bytes.Equal(encoded, encodedKnown) {
		return fail("checkpoint claims are not canonical")
	}
	// The empty log (size 0) has a zero-length commitment, which must still be
	// a byte string: a null decodes to nil and re-encodes as null.
	if claims.Kind != wireKind || claims.Commitment == nil || (claims.LogSize > 0 && len(claims.Commitment) == 0) || claims.PrevCommitment == nil || claims.IssuedAt == "" {
		return fail("checkpoint claims are invalid")
	}
	wire := wireClaims{
		LogSize: claims.LogSize, PrevSize: claims.PrevSize, Commitment: claims.Commitment,
		PrevCommitment: claims.PrevCommitment, IssuedAt: claims.IssuedAt,
	}
	if value, ok := entries["cadence"]; ok {
		var cadence uint64
		if value[0]>>5 == 0 && mode.Unmarshal(value, &cadence) == nil && cadence <= cll.MaxPortableInteger {
			wire.Cadence = &cadence
		} else {
			wire.cadenceInvalid = true
		}
	}
	// Check 4: each commitment is h.Size() bytes per peak of its size. A
	// checkpoint over the other log hash fails here, as the signature profile's
	// own check does.
	for _, c := range []struct {
		size       uint64
		commitment []byte
	}{{claims.LogSize, claims.Commitment}, {claims.PrevSize, claims.PrevCommitment}} {
		if leaves, ok := mmr.LeafCount(c.size); ok && len(c.commitment) != h.Size()*bits.OnesCount64(leaves) && len(c.commitment)%h.Size() == 0 {
			return wireClaims{}, nil, nil, nil, &SignatureError{Code: "commitment-length", Detail: fmt.Sprintf("%s log peaks are %d bytes", h, h.Size())}
		}
	}
	newPeaks, err := splitNodes(h, claims.Commitment, "commitment")
	if err != nil {
		return wireClaims{}, nil, nil, nil, err
	}
	prevPeaks, err := splitNodes(h, claims.PrevCommitment, "previous commitment")
	if err != nil {
		return wireClaims{}, nil, nil, nil, err
	}
	if err := checkSizesAndPeaks(claims.LogSize, claims.PrevSize, newPeaks, prevPeaks); err != nil {
		return wireClaims{}, nil, nil, nil, err
	}
	if claims.LeafCount != nil {
		if leaves, _ := mmr.LeafCount(claims.LogSize); *claims.LeafCount != leaves {
			return fail("checkpoint leaf_count is invalid")
		}
	}
	if claims.ConsistencyProof == nil {
		return wire, newPeaks, prevPeaks, nil, nil
	}
	switch {
	case claims.PrevSize == 0:
		return fail("first checkpoint cannot carry a consistency proof")
	case claims.PrevSize == claims.LogSize:
		return fail("checkpoint whose log did not grow cannot carry a consistency proof")
	}
	witness, right, err := parseWire02Proof(claims.ConsistencyProof, claims.PrevSize, claims.LogSize, h.Size())
	if err != nil {
		return wireClaims{}, nil, nil, nil, err
	}
	if err := checkRightPeaks(right, newPeaks, claims.PrevSize, claims.LogSize); err != nil {
		return wireClaims{}, nil, nil, nil, err
	}
	return wire, newPeaks, prevPeaks, &mmr.ConsistencyProof{
		V: 1, Kind: "consistency", OldSize: claims.PrevSize, NewSize: claims.LogSize,
		OldPeaks: clonePeaks(prevPeaks), Witness: witness, NewPeaks: clonePeaks(newPeaks),
	}, nil
}

// splitNodes splits a commitment into nodes of h.Size() bytes, tallest first.
func splitNodes(h mmr.Hash, commitment []byte, name string) ([][]byte, error) {
	if len(commitment)%h.Size() != 0 {
		return nil, &SignatureError{Code: "commitment-length", Detail: fmt.Sprintf("%s log peaks are %d bytes", h, h.Size())}
	}
	peaks := make([][]byte, 0, len(commitment)/h.Size())
	for i := 0; i < len(commitment); i += h.Size() {
		peaks = append(peaks, bytes.Clone(commitment[i:i+h.Size()]))
	}
	return peaks, nil
}
