package checkpoint

import (
	"context"
	"crypto/mldsa"
	"encoding/hex"
	"fmt"
	"io"

	"github.com/action-state-group/checkpointed-local-log/go/mmr"
	"github.com/veraison/go-cose"
)

// TrustedSigner is a signing key a verifier trusts for one log, with the
// profile that fixes how its kid is derived. Build one with NewTrustedSigner:
// it copies the key and checks that the algorithm, key and profile fit
// together, so the caller's later changes to their slice cannot alter what it
// trusts. The log binding means a key trusted for one log does not vouch for a
// checkpoint that claims another.
type TrustedSigner struct {
	issuer  string
	logID   string
	key     TrustedKey
	profile SignatureProfile
}

// NewTrustedSigner returns the signer trusted for the log whose iss and sub
// are both logID: NewTrustedSignerForLog(logID, logID, key, profile).
func NewTrustedSigner(logID string, key TrustedKey, profile SignatureProfile) (TrustedSigner, error) {
	return NewTrustedSignerForLog(logID, logID, key, profile)
}

// NewTrustedSignerForLog returns the signer trusted for the one log
// (issuer, subject) with key under profile; it covers no other log of the
// issuer. Its LogID is the id a Record of that log carries. The profile must be ProfileDefault or ProfileCNSA2, the key an OKP Ed25519 key
// or an AKP ML-DSA-65 or ML-DSA-87 key of the right length, and under
// ProfileCNSA2 the key must be ML-DSA-87.
func NewTrustedSignerForLog(issuer, subject string, key TrustedKey, profile SignatureProfile) (TrustedSigner, error) {
	if !validLogID(issuer, true) || !validLogID(subject, true) {
		return TrustedSigner{}, fmt.Errorf("trusted signer needs a valid log id")
	}
	if profile != ProfileDefault && profile != ProfileCNSA2 {
		return TrustedSigner{}, fmt.Errorf("unknown signature profile %d", profile)
	}
	alg := key.Alg
	if key.Kty == KeyTypeOKP {
		alg = AlgEdDSA
	}
	if !keyFitsAlg(key, alg) || !acceptedAlg(alg, profile) {
		return TrustedSigner{}, fmt.Errorf("trusted key does not fit the signature profile")
	}
	key.Pub = append([]byte(nil), key.Pub...)
	return TrustedSigner{issuer: issuer, logID: logIDOf(issuer, subject, 0, false), key: key, profile: profile}, nil
}

// LogID is the log the signer is trusted for.
func (t TrustedSigner) LogID() string { return t.logID }

// Issuer is the iss of the signer's log. Two logs can have one LogID: compare
// (Issuer, LogID).
func (t TrustedSigner) Issuer() string { return t.issuer }

// PublicKey returns a copy of the signer's public key bytes: the raw FIPS 204
// key for ML-DSA, the raw 32 bytes for Ed25519.
func (t TrustedSigner) PublicKey() []byte { return append([]byte(nil), t.key.Pub...) }

// KeyID is the lowercase hex of the key's -03 key identifier, the value a
// Record's KeyID carries.
func (t TrustedSigner) KeyID() (string, error) {
	kid, err := KeyID(t.key, t.profile)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(kid), nil
}

// MLDSASigner emits checkpoint records signed with ML-DSA-65 (-49) or
// ML-DSA-87 (-50), pure ML-DSA with the empty context (RFC 9964). Its key_id
// and protected kid are the RFC 9679 thumbprint of the AKP key that
// KeyID(TrustedKey, profile) derives: SHA-256, or SHA-384 under ProfileCNSA2.
// Like Ed25519Signer it is a reference Signer (runner.go); under
// ProfileDefault the log identity, MMR_SHA256 and the claims are the same, so
// a key or algorithm change continues the log. Under ProfileCNSA2 the log is
// MMR_SHA384 (-05 "The Log Structure"), so a CNSA 2.0 signer signs only
// 48-byte peaks and the check of every newly signed checkpoint
// (VerifyCheckpoint) refuses a 32-byte tree (commitment-length).
var _ Signer = (*MLDSASigner)(nil)

type MLDSASigner struct {
	private *mldsa.PrivateKey
	trusted TrustedSigner // key and profile only: it has no log
	alg     int64
	kid     []byte
	keyID   string
}

// NewMLDSASigner returns a signer for an ML-DSA-65 or ML-DSA-87 key. The
// CNSA 2.0 profile requires ML-DSA-87.
func NewMLDSASigner(private *mldsa.PrivateKey, profile SignatureProfile) (signer *MLDSASigner, err error) {
	if private == nil {
		return nil, fmt.Errorf("ML-DSA private key is required")
	}
	// A zero mldsa.PrivateKey (not made by GenerateKey or NewPrivateKey)
	// panics when used; refuse it instead.
	defer func() {
		if recover() != nil {
			signer, err = nil, fmt.Errorf("ML-DSA private key is not initialized")
		}
	}()
	var alg int64
	switch private.PublicKey().Parameters() {
	case mldsa.MLDSA65():
		alg = AlgMLDSA65
	case mldsa.MLDSA87():
		alg = AlgMLDSA87
	default:
		return nil, fmt.Errorf("only ML-DSA-65 and ML-DSA-87 keys sign checkpoints")
	}
	pub := private.PublicKey().Bytes()
	// The log is not known here; the key and profile checks only need a
	// well-formed placeholder, which is never exposed.
	trusted, err := NewTrustedSigner("signer", TrustedKey{Kty: KeyTypeAKP, Alg: alg, Pub: pub}, profile)
	if err != nil {
		return nil, err
	}
	kid, err := KeyID(trusted.key, profile)
	if err != nil {
		return nil, err
	}
	return &MLDSASigner{private: private, trusted: trusted, alg: alg, kid: kid, keyID: hex.EncodeToString(kid)}, nil
}

// Algorithm is the COSE algorithm the signer writes: -49 or -50.
func (s *MLDSASigner) Algorithm() int64 { return s.alg }

// TrustedSigner is the public side of the signer as a verifier trusts it for
// the log logID.
func (s *MLDSASigner) TrustedSigner(logID string) (TrustedSigner, error) {
	return NewTrustedSigner(logID, s.trusted.key, s.trusted.profile)
}

func (s *MLDSASigner) KeyID() string { return s.keyID }

func (s *MLDSASigner) SignCheckpoint(ctx context.Context, payload []byte, newPeaks, prevPeaks [][]byte, proof *mmr.ConsistencyProof) ([]byte, error) {
	return s.signCheckpoint(ctx, payload, newPeaks, prevPeaks, proof, nil)
}

// SignCheckpointWithCadence signs a checkpoint carrying the producer's
// positive, portable maximum checkpoint interval in seconds.
func (s *MLDSASigner) SignCheckpointWithCadence(ctx context.Context, payload []byte, newPeaks, prevPeaks [][]byte, proof *mmr.ConsistencyProof, cadence uint64) ([]byte, error) {
	return s.signCheckpoint(ctx, payload, newPeaks, prevPeaks, proof, &cadence)
}

func (s *MLDSASigner) signCheckpoint(ctx context.Context, payload []byte, newPeaks, prevPeaks [][]byte, proof *mmr.ConsistencyProof, cadence *uint64) ([]byte, error) {
	return signCheckpointCOSE(ctx, s, payload, newPeaks, prevPeaks, proof, cadence, cose.Algorithm(s.alg), s.kid, mldsaCOSESigner{private: s.private, alg: cose.Algorithm(s.alg)})
}

// Hash is the log hash of the signer's profile: MMR_SHA384 under CNSA 2.0.
func (s *MLDSASigner) Hash() mmr.Hash { return s.trusted.profile.Hash() }

func (s *MLDSASigner) VerifyCheckpoint(payload, statement []byte) error {
	record, err := ParseRecordWith(s.Hash(), statement)
	if err != nil {
		return err
	}
	if err := record.matchPayload(payload); err != nil {
		return err
	}
	if record.KeyID != s.keyID || record.Alg != s.alg {
		return fmt.Errorf("checkpoint payload mismatch")
	}
	if _, err := VerifySignatureProfile(statement, s.trusted.key, s.trusted.profile); err != nil {
		return err
	}
	return record.defaultForm(CheckNodeValues(s.trusted.profile, record.NewPeaks, record.PrevPeaks))
}

// mldsaCOSESigner is the cose.Signer go-cose lacks for ML-DSA: it signs the
// COSE Sig_structure as the message, with the empty context (RFC 9964).
type mldsaCOSESigner struct {
	private *mldsa.PrivateKey
	alg     cose.Algorithm
}

func (m mldsaCOSESigner) Algorithm() cose.Algorithm { return m.alg }

func (m mldsaCOSESigner) Sign(rand io.Reader, content []byte) ([]byte, error) {
	return m.private.Sign(rand, content, &mldsa.Options{})
}
