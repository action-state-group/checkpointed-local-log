package witness

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/action-state-group/checkpointed-local-log/go/checkpoint"
	"github.com/action-state-group/checkpointed-local-log/go/cll"
)

// ErrSignerNotTrusted reports a checkpoint whose signature key the caller has
// not given the witness code to trust: an ML-DSA checkpoint needs a trusted
// signer whose key identifier it names.
var ErrSignerNotTrusted = errors.New("checkpoint signer is not trusted")

// eitherForm passes a checkpoint in either claims form. A witness handles
// stored history; checkpoint.ErrEarlierForm comes only after every check passed.
func eitherForm(err error) error {
	if errors.Is(err, checkpoint.ErrEarlierForm) {
		return nil
	}
	return err
}

// verifyCheckpointSignature is the signature step after ParseRecord, which does
// not verify; statement is the bytes record was parsed from. With a list of
// trusted signers, the record must be signed by one trusted for its log whose
// key identifier its kid names: a key the caller has not listed, an Ed25519 key
// included, does not vouch for it, and an empty list trusts nothing. With no
// list (nil), only an Ed25519 record verifies, against the key it carries.
func verifyCheckpointSignature(statement []byte, record checkpoint.Record, trusted []checkpoint.TrustedSigner) error {
	for _, signer := range trusted {
		if id, err := signer.KeyID(); err == nil && id == record.KeyID && signer.Issuer() == record.Issuer && signer.LogID() == record.LogID {
			return eitherForm(record.VerifySignatureWith(signer))
		}
	}
	if trusted == nil && (record.Alg == checkpoint.AlgEdDSA || record.Alg == checkpoint.AlgEd25519) {
		return eitherForm(record.VerifySignature())
	}
	// No key would make a malformed statement verify, so it does not wait for one.
	if checkpoint.StatementOutcome(statement, []checkpoint.TrustedSigner{}) == checkpoint.OutcomeMalformed {
		return fmt.Errorf("checkpoint statement is malformed")
	}
	return fmt.Errorf("%w: algorithm %d key %s", ErrSignerNotTrusted, record.Alg, record.KeyID)
}

// KeyHeader is an optional witness request header: the ML-DSA public key of
// the checkpoint being submitted, in unpadded base64url. An ML-DSA kid is a
// thumbprint, so a witness holding no key for the log needs it to check the
// statement. It is defined by the working draft -05 (not yet posted; -04 is the latest posted), section "The Checkpoint-Key Header
// Field"; any witness may read it.
const KeyHeader = "Checkpoint-Key"

// checkpointKey is the KeyHeader value for record, a checkpoint
// verifyCheckpointSignature accepted under trusted: the matching signer's key
// for an ML-DSA statement, else "".
func checkpointKey(record checkpoint.Record, trusted []checkpoint.TrustedSigner) string {
	if record.Alg != checkpoint.AlgMLDSA65 && record.Alg != checkpoint.AlgMLDSA87 {
		return ""
	}
	for _, signer := range trusted {
		if id, err := signer.KeyID(); err == nil && id == record.KeyID && signer.Issuer() == record.Issuer && signer.LogID() == record.LogID {
			return base64.RawURLEncoding.EncodeToString(signer.PublicKey())
		}
	}
	return ""
}

// DefaultMaxResponseBytes is the shared portable witness-response limit.
const DefaultMaxResponseBytes = cll.MaxWitnessResponseBytes

// DefaultRequestTimeout prevents one unavailable witness from hanging its runner.
const DefaultRequestTimeout = 30 * time.Second

// EntryHashSchemeCheckpointDigest is the witness protocol wire label for a
// checkpoint digest registered as raw bytes with the transparency log.
const EntryHashSchemeCheckpointDigest = "legacy"

// Receipt contains the bounded witness response needed for offline verification.
type Receipt struct {
	Bytes           []byte
	EntryHash       string
	EntryHashScheme string
	LeafIndex       int64
	TreeSize        int64
	// UnsignedWitnessReason is what the witness said, in an unsigned response
	// header, about why the Receipt asserts no continuity. Nothing counts by it
	// and no store keeps it.
	UnsignedWitnessReason string
}

// HTTPError preserves the status used for retry classification.
type HTTPError struct {
	StatusCode int
	Body       string
	// UnsignedWitnessReason is the witness's unsigned word on why it refused.
	UnsignedWitnessReason string
}

func (e *HTTPError) Error() string {
	return fmt.Sprintf("witness returned HTTP %d: %s", e.StatusCode, e.Body)
}
func (e *HTTPError) Retryable() bool {
	return e.StatusCode == http.StatusRequestTimeout || e.StatusCode == http.StatusTooManyRequests || e.StatusCode >= 500
}

type transportError struct{ cause error }

func (e *transportError) Error() string { return e.cause.Error() }
func (e *transportError) Unwrap() error { return e.cause }

// Client submits signed checkpoints to a witness service.
type Client struct {
	endpoint string
	http     *http.Client
	maxBytes int64
	trusted  []checkpoint.TrustedSigner
}

// WithTrustedSigners returns a copy of the client that verifies a checkpoint
// against signers, the keys and profiles the caller trusts for the log it
// submits (each built for that log). Once a list is given, a checkpoint signed
// by a key not listed for its log is refused, an Ed25519 key included, so list
// a key a rotation leaves queued; an empty, non-nil slice trusts nothing.
// With no list (nil, as when this is called with no argument) only an Ed25519
// checkpoint verifies, against the key it carries; ML-DSA checkpoints (-49,
// -50) always need a trusted signer.
func (c *Client) WithTrustedSigners(signers ...checkpoint.TrustedSigner) *Client {
	next := *c
	next.trusted = slices.Clone(signers)
	return &next
}

// NewClient constructs a redirect-rejecting, response-bounded client.
func NewClient(baseURL string, client *http.Client, maxResponseBytes int64) (*Client, error) {
	if baseURL == "" {
		return nil, fmt.Errorf("base URL is required")
	}
	parsed, err := url.Parse(baseURL)
	if err != nil || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || parsed.Scheme != "http" && parsed.Scheme != "https" {
		return nil, fmt.Errorf("base URL must be an HTTP(S) origin or path")
	}
	if maxResponseBytes == 0 {
		maxResponseBytes = DefaultMaxResponseBytes
	}
	if maxResponseBytes < 1 {
		return nil, fmt.Errorf("max response bytes must be positive")
	}
	if client == nil {
		client = http.DefaultClient
	}
	copyClient := *client
	if copyClient.Timeout == 0 {
		copyClient.Timeout = DefaultRequestTimeout
	}
	copyClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &Client{endpoint: strings.TrimRight(baseURL, "/") + "/checkpoints", http: &copyClient, maxBytes: maxResponseBytes}, nil
}

func (c *Client) Submit(ctx context.Context, signedCheckpoint []byte) (Receipt, error) {
	record, err := checkpoint.ParseRecord(signedCheckpoint)
	if err != nil {
		return Receipt{}, err
	}
	if err := verifyCheckpointSignature(signedCheckpoint, record, c.trusted); err != nil {
		return Receipt{}, err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint, bytes.NewReader(signedCheckpoint))
	if err != nil {
		return Receipt{}, err
	}
	request.Header.Set("Content-Type", checkpoint.ContentType)
	request.Header.Set("Accept", "application/json")
	if key := checkpointKey(record, c.trusted); key != "" {
		request.Header.Set(KeyHeader, key)
	}
	response, err := c.http.Do(request)
	if err != nil {
		return Receipt{}, &transportError{cause: err}
	}
	raw, readErr := io.ReadAll(io.LimitReader(response.Body, c.maxBytes+1))
	err = errors.Join(readErr, response.Body.Close())
	if err != nil {
		return Receipt{}, &transportError{cause: err}
	}
	if int64(len(raw)) > c.maxBytes {
		return Receipt{}, fmt.Errorf("witness response exceeds %d bytes", c.maxBytes)
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return Receipt{}, &HTTPError{StatusCode: response.StatusCode, Body: boundedText(strings.TrimSpace(string(raw)))}
	}
	var wire struct {
		ReceiptB64      string `json:"receipt_b64"`
		EntryHash       string `json:"entry_hash"`
		EntryHashScheme string `json:"entry_hash_scheme"`
		LeafIndex       int64  `json:"leaf_index"`
		TreeSize        int64  `json:"tree_size"`
	}
	// The witness response is versioned additively. Validate every field this
	// client consumes while allowing new, bounded fields from newer servers.
	if err := json.Unmarshal(raw, &wire); err != nil {
		return Receipt{}, fmt.Errorf("decode witness response: %w", err)
	}
	if wire.EntryHashScheme != EntryHashSchemeCheckpointDigest {
		return Receipt{}, fmt.Errorf("unsupported entry hash scheme %q", wire.EntryHashScheme)
	}
	entryHash, err := hex.DecodeString(wire.EntryHash)
	if err != nil || len(entryHash) != 32 || hex.EncodeToString(entryHash) != wire.EntryHash {
		return Receipt{}, fmt.Errorf("invalid entry hash")
	}
	if wire.TreeSize <= 0 || wire.LeafIndex < 0 || wire.LeafIndex >= wire.TreeSize ||
		uint64(wire.TreeSize) > cll.MaxPortableInteger || uint64(wire.LeafIndex) > cll.MaxPortableInteger {
		return Receipt{}, fmt.Errorf("invalid transparency position")
	}
	receiptBytes, err := base64.StdEncoding.Strict().DecodeString(wire.ReceiptB64)
	if err != nil || len(receiptBytes) == 0 {
		return Receipt{}, fmt.Errorf("invalid receipt base64")
	}
	return Receipt{Bytes: receiptBytes, EntryHash: wire.EntryHash, EntryHashScheme: wire.EntryHashScheme, LeafIndex: wire.LeafIndex, TreeSize: wire.TreeSize}, nil
}

// boundedText normalizes operational error text into a form that is stable
// across a durable JSON round-trip: always valid UTF-8 and never longer than
// cll.MaxReasonBytes. A remote witness body can contain invalid or mid-rune
// bytes; encoding/json rewrites invalid UTF-8 to U+FFFD (three bytes each), so
// a raw byte truncation could grow past the cap after persistence and then
// fail backend validation on reopen. Normalizing first, then trimming to a
// rune boundary, keeps len(boundedText(x)) <= cll.MaxReasonBytes after storage.
func boundedText(value string) string {
	value = strings.ToValidUTF8(value, "�")
	if len(value) <= cll.MaxReasonBytes {
		return value
	}
	value = value[:cll.MaxReasonBytes]
	for len(value) > 0 && !utf8.ValidString(value) {
		value = value[:len(value)-1]
	}
	return value
}

// IsRetryable reports timeout, 408, 429, and 5xx failures, and a SCRAPI
// registration still pending after its poll budget.
func IsRetryable(err error) bool {
	if errors.Is(err, ErrSCRAPIPending) {
		return true
	}
	var target *HTTPError
	if errors.As(err, &target) {
		return target.Retryable()
	}
	var transport *transportError
	if errors.As(err, &transport) {
		return true
	}
	var networkError net.Error
	return errors.As(err, &networkError)
}
