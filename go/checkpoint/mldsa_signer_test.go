package checkpoint

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"testing"
	"time"

	"github.com/action-state-group/checkpointed-local-log/go/cll"
	"github.com/action-state-group/checkpointed-local-log/go/mmr"
	"github.com/fxamacker/cbor/v2"
	"github.com/stretchr/testify/require"
	"github.com/veraison/go-cose"
)

func trustedFor(t *testing.T, signer *MLDSASigner, logID string) TrustedSigner {
	t.Helper()
	trusted, err := signer.TrustedSigner(logID)
	require.NoError(t, err)
	return trusted
}

func newTestMLDSASigner(t *testing.T, params mldsa.Parameters, profile SignatureProfile) *MLDSASigner {
	t.Helper()
	key, err := mldsa.GenerateKey(params)
	require.NoError(t, err)
	signer, err := NewMLDSASigner(key, profile)
	require.NoError(t, err)
	return signer
}

func testPayload(t *testing.T, keyID string) ([]byte, []byte) {
	t.Helper()
	peak := bytes.Repeat([]byte{0xab}, 32)
	payload, err := (Payload{
		LogID: "mldsa-log", KeyID: keyID, MMRSize: 1,
		Root: hex.EncodeToString(peak), Timestamp: time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC),
	}).CanonicalJSON()
	require.NoError(t, err)
	return payload, peak
}

// A signer built from the vectors' seed has the vectors' kid: the kid of
// every ML-DSA vector key comes from the same KeyID derivation the signer uses.
func TestMLDSASignerKeyIDReproducesVectorKids(t *testing.T) {
	v := loadSigVectors(t)
	seed := bytes.Repeat([]byte{7}, mldsa.PrivateKeySize)
	seen := 0
	for _, c := range v.Cases {
		if c.Expect != "valid" || c.Key.Kty != KeyTypeAKP {
			continue
		}
		params, profile := mldsa.MLDSA65(), ProfileDefault
		if c.Alg == AlgMLDSA87 {
			params = mldsa.MLDSA87()
		}
		if c.Profile == "cnsa2" {
			profile = ProfileCNSA2
		}
		t.Run(c.ID, func(t *testing.T) {
			key, err := mldsa.NewPrivateKey(params, seed)
			require.NoError(t, err)
			signer, err := NewMLDSASigner(key, profile)
			require.NoError(t, err)
			require.Equal(t, c.Kid, signer.KeyID())
			require.Equal(t, c.Alg, signer.Algorithm())
			require.Equal(t, c.Key.Pub, hex.EncodeToString(key.PublicKey().Bytes()))
		})
		seen++
	}
	require.Equal(t, 6, seen)
}

func TestMLDSASignerSignsVerifiableCheckpoints(t *testing.T) {
	for _, test := range []struct {
		name    string
		params  mldsa.Parameters
		profile SignatureProfile
		alg     int64
		kidLen  int
	}{
		{"ml-dsa-65", mldsa.MLDSA65(), ProfileDefault, AlgMLDSA65, 32},
		{"ml-dsa-87", mldsa.MLDSA87(), ProfileDefault, AlgMLDSA87, 32},
	} {
		t.Run(test.name, func(t *testing.T) {
			signer := newTestMLDSASigner(t, test.params, test.profile)
			require.Len(t, signer.KeyID(), 2*test.kidLen)
			payload, peak := testPayload(t, signer.KeyID())
			statement, err := signer.SignCheckpoint(t.Context(), payload, [][]byte{peak}, nil, nil)
			require.NoError(t, err)

			// The -03 verifier accepts what the signer wrote.
			got, err := VerifySignatureProfile(statement, TrustedKey{Kty: KeyTypeAKP, Alg: test.alg, Pub: signer.trusted.key.Pub}, test.profile)
			require.NoError(t, err)
			require.NotEmpty(t, got)
			require.Len(t, mustSign1(t, statement).Signature, SignatureLength(test.alg))

			// So does the package's own read path.
			record, err := ParseRecord(statement)
			require.NoError(t, err)
			require.Equal(t, test.alg, record.Alg)
			require.Equal(t, signer.KeyID(), record.KeyID)
			require.NoError(t, signer.VerifyCheckpoint(payload, statement))
			require.NoError(t, record.VerifySignatureWith(trustedFor(t, signer, "mldsa-log")))
			require.Error(t, record.VerifySignatureWith(trustedFor(t, signer, "other-log")), "trust is bound to the log")
			// Relabeling the parsed record's LogID does not move the trust: it is the signed claim that counts.
			relabeled := record
			relabeled.LogID = "other-log"
			require.Error(t, relabeled.VerifySignatureWith(trustedFor(t, signer, "other-log")))
			require.Error(t, record.VerifySignature(), "an AKP record has no self-contained key")
			require.Error(t, signer.VerifyCheckpoint(bytes.Replace(payload, []byte("mldsa-log"), []byte("changed--"), 1), statement))
		})
	}
}

func TestMLDSASignerSignsCadenceAndLinkedCheckpoints(t *testing.T) {
	signer := newTestMLDSASigner(t, mldsa.MLDSA65(), ProfileDefault)
	tree, err := mmr.New(nil)
	require.NoError(t, err)
	for index := 1; index <= 3; index++ {
		_, err = tree.AppendHexIdentity(fmt.Sprintf("%064x", index))
		require.NoError(t, err)
	}
	oldSize := tree.Size()
	oldRoot, err := tree.Root()
	require.NoError(t, err)
	for index := 4; index <= 7; index++ {
		_, err = tree.AppendHexIdentity(fmt.Sprintf("%064x", index))
		require.NoError(t, err)
	}
	newRoot, err := tree.Root()
	require.NoError(t, err)
	newPeaks, err := tree.PeakHashesAt(tree.Size())
	require.NoError(t, err)
	oldPeaks, err := tree.PeakHashesAt(oldSize)
	require.NoError(t, err)
	proof, err := tree.ConsistencyProof(oldSize, tree.Size())
	require.NoError(t, err)
	payload, err := (Payload{
		LogID: "mldsa-log", KeyID: signer.KeyID(), MMRSize: tree.Size(), Root: hex.EncodeToString(newRoot),
		PrevSize: oldSize, PrevRoot: hex.EncodeToString(oldRoot), Timestamp: time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC),
	}).CanonicalJSON()
	require.NoError(t, err)

	statement, err := signer.SignCheckpointWithCadence(t.Context(), payload, newPeaks, oldPeaks, &proof, 250)
	require.NoError(t, err)
	record, err := ParseRecord(statement)
	require.NoError(t, err)
	require.NotNil(t, record.Cadence)
	require.Equal(t, uint64(250), *record.Cadence)
	require.NotNil(t, record.ConsistencyProof)
	require.True(t, mmr.VerifyConsistency(oldRoot, newRoot, *record.ConsistencyProof))
	require.NoError(t, signer.VerifyCheckpoint(payload, statement))

	_, err = signer.SignCheckpointWithCadence(t.Context(), payload, newPeaks, oldPeaks, &proof, 0)
	require.ErrorContains(t, err, "positive portable integer")
	_, err = signer.SignCheckpointWithCadence(t.Context(), payload, newPeaks, oldPeaks, &proof, cll.MaxPortableInteger+1)
	require.ErrorContains(t, err, "positive portable integer")
}

func TestMLDSASignerRefusesWrongKeysAndContext(t *testing.T) {
	_, err := NewMLDSASigner(nil, ProfileDefault)
	require.Error(t, err)
	key44, err := mldsa.GenerateKey(mldsa.MLDSA44())
	require.NoError(t, err)
	_, err = NewMLDSASigner(key44, ProfileDefault)
	require.ErrorContains(t, err, "ML-DSA-65 and ML-DSA-87")
	key65, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	_, err = NewMLDSASigner(key65, ProfileCNSA2)
	require.Error(t, err, "CNSA 2.0 accepts ML-DSA-87 only")
	_, err = NewMLDSASigner(key65, SignatureProfile(9))
	require.Error(t, err)

	signer := newTestMLDSASigner(t, mldsa.MLDSA65(), ProfileDefault)
	other := newTestMLDSASigner(t, mldsa.MLDSA65(), ProfileDefault)
	payload, peak := testPayload(t, other.KeyID())
	_, err = signer.SignCheckpoint(t.Context(), payload, [][]byte{peak}, nil, nil)
	require.ErrorContains(t, err, "payload key does not match signer")
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	payload, peak = testPayload(t, signer.KeyID())
	_, err = signer.SignCheckpoint(canceled, payload, [][]byte{peak}, nil, nil)
	require.ErrorIs(t, err, context.Canceled)
}

// The signature is pure ML-DSA with the empty context: it verifies as such
// and not under a non-empty context.
func TestMLDSASignerUsesEmptyContext(t *testing.T) {
	signer := newTestMLDSASigner(t, mldsa.MLDSA65(), ProfileDefault)
	message := []byte("sig structure")
	signature, err := mldsaCOSESigner{private: signer.private, alg: cose.Algorithm(AlgMLDSA65)}.Sign(rand.Reader, message)
	require.NoError(t, err)
	require.NoError(t, mldsa.Verify(signer.private.PublicKey(), message, signature, nil))
	require.Error(t, mldsa.Verify(signer.private.PublicKey(), message, signature, &mldsa.Options{Context: "cll"}))
}

// forge signs a checkpoint COSE_Sign1 with whatever algorithm, kid and key a
// test names, so the read path's refusals can be exercised.
func forge(t *testing.T, alg int64, kid []byte, key *mldsa.PrivateKey, keyID string) ([]byte, []byte) {
	t.Helper()
	payload, peak := testPayload(t, keyID)
	statement, err := signCheckpointCOSE(t.Context(), stubVerifier{keyID: keyID}, payload, [][]byte{peak}, nil, nil, nil, cose.Algorithm(alg), kid, mldsaCOSESigner{private: key, alg: cose.Algorithm(alg)})
	require.NoError(t, err)
	return payload, statement
}

type stubVerifier struct{ keyID string }

func (s stubVerifier) KeyID() string { return s.keyID }
func (stubVerifier) SignCheckpoint(context.Context, []byte, [][]byte, [][]byte, *mmr.ConsistencyProof) ([]byte, error) {
	return nil, nil
}
func (stubVerifier) VerifyCheckpoint([]byte, []byte) error { return nil }

func mustSign1(t *testing.T, statement []byte) cose.Sign1Message {
	t.Helper()
	var message cose.Sign1Message
	require.NoError(t, message.UnmarshalCBOR(statement))
	return message
}

func TestMLDSAReadPathRefusesThe03Negatives(t *testing.T) {
	signer := newTestMLDSASigner(t, mldsa.MLDSA65(), ProfileDefault)
	key65 := signer.private
	pub65 := signer.trusted.key.Pub
	kidOf := func(alg int64, pub []byte, profile SignatureProfile) []byte {
		kid, err := KeyID(TrustedKey{Kty: KeyTypeAKP, Alg: alg, Pub: pub}, profile)
		require.NoError(t, err)
		return kid
	}
	good := kidOf(AlgMLDSA65, pub65, ProfileDefault)

	t.Run("raw public key as kid", func(t *testing.T) {
		_, statement := forge(t, AlgMLDSA65, pub65, key65, signer.KeyID())
		_, err := ParseRecord(statement)
		require.ErrorContains(t, err, "key id")
	})
	t.Run("SHA-384 kid on ML-DSA-65", func(t *testing.T) {
		kid := kidOf(AlgMLDSA65, pub65, ProfileCNSA2)
		payload, statement := forge(t, AlgMLDSA65, kid, key65, hex.EncodeToString(kid))
		_ = payload
		_, err := ParseRecord(statement)
		require.ErrorContains(t, err, "key id")
	})
	t.Run("ML-DSA-44 is not in the verify set", func(t *testing.T) {
		key44, err := mldsa.GenerateKey(mldsa.MLDSA44())
		require.NoError(t, err)
		kid := kidOf(-48, key44.PublicKey().Bytes(), ProfileDefault)
		_, statement := forge(t, -48, kid, key44, hex.EncodeToString(kid))
		_, err = ParseRecord(statement)
		require.ErrorContains(t, err, "algorithm")
	})
	t.Run("default signer refuses the SHA-384 kid of ML-DSA-87", func(t *testing.T) {
		signer87 := newTestMLDSASigner(t, mldsa.MLDSA87(), ProfileDefault)
		pub := signer87.trusted.key.Pub
		kid := kidOf(AlgMLDSA87, pub, ProfileCNSA2)
		payload, statement := forge(t, AlgMLDSA87, kid, signer87.private, hex.EncodeToString(kid))
		_, err := ParseRecord(statement)
		require.NoError(t, err)
		require.Error(t, signer87.VerifyCheckpoint(payload, statement))
	})
	t.Run("CNSA 2.0 signer refuses a SHA-256 kid", func(t *testing.T) {
		cnsa := newTestMLDSASigner(t, mldsa.MLDSA87(), ProfileCNSA2)
		kid := kidOf(AlgMLDSA87, cnsa.trusted.key.Pub, ProfileDefault)
		payload, statement := forge(t, AlgMLDSA87, kid, cnsa.private, hex.EncodeToString(kid))
		require.Error(t, cnsa.VerifyCheckpoint(payload, statement))
	})
	t.Run("algorithm and key level mismatch", func(t *testing.T) {
		// alg -50 in the header, signed by the ML-DSA-65 key: the signer's own key does not fit.
		payload, statement := forge(t, AlgMLDSA87, good, key65, signer.KeyID())
		require.Error(t, signer.VerifyCheckpoint(payload, statement))
	})
	t.Run("truncated, extended and tampered signature", func(t *testing.T) {
		payload, peak := testPayload(t, signer.KeyID())
		statement, err := signer.SignCheckpoint(t.Context(), payload, [][]byte{peak}, nil, nil)
		require.NoError(t, err)
		for name, edit := range map[string]func([]byte) []byte{
			"truncated": func(s []byte) []byte { return s[:len(s)-1] },
			"extended":  func(s []byte) []byte { return append(append([]byte(nil), s...), 0) },
			"tampered":  func(s []byte) []byte { c := append([]byte(nil), s...); c[len(c)-1] ^= 1; return c },
		} {
			message := mustSign1(t, statement)
			message.Signature = edit(message.Signature)
			mutated, err := message.MarshalCBOR()
			require.NoError(t, err, name)
			require.Error(t, signer.VerifyCheckpoint(payload, mutated), name)
		}
	})
	t.Run("an Ed25519 signer refuses an ML-DSA record", func(t *testing.T) {
		edSigner, err := NewEd25519Signer(newEd25519Key(t))
		require.NoError(t, err)
		payload, peak := testPayload(t, signer.KeyID())
		statement, err := signer.SignCheckpoint(t.Context(), payload, [][]byte{peak}, nil, nil)
		require.NoError(t, err)
		require.Error(t, edSigner.VerifyCheckpoint(payload, statement))
	})
}

func TestTrustedSignerCopiesAndValidatesTheKey(t *testing.T) {
	signer := newTestMLDSASigner(t, mldsa.MLDSA65(), ProfileDefault)
	pub := append([]byte(nil), signer.trusted.key.Pub...)
	payload, peak := testPayload(t, signer.KeyID())
	statement, err := signer.SignCheckpoint(t.Context(), payload, [][]byte{peak}, nil, nil)
	require.NoError(t, err)
	record, err := ParseRecord(statement)
	require.NoError(t, err)

	trusted, err := NewTrustedSigner("mldsa-log", TrustedKey{Kty: KeyTypeAKP, Alg: AlgMLDSA65, Pub: pub}, ProfileDefault)
	require.NoError(t, err)
	for index := range pub {
		pub[index] ^= 0xff
	}
	require.NoError(t, record.VerifySignatureWith(trusted), "the caller's later change to its slice must not alter the trusted key")
	id, err := trusted.KeyID()
	require.NoError(t, err)
	require.Equal(t, signer.KeyID(), id)

	for name, test := range map[string]struct {
		key     TrustedKey
		profile SignatureProfile
	}{
		"unknown profile":         {TrustedKey{Kty: KeyTypeAKP, Alg: AlgMLDSA65, Pub: signer.trusted.key.Pub}, SignatureProfile(5)},
		"short key":               {TrustedKey{Kty: KeyTypeAKP, Alg: AlgMLDSA65, Pub: signer.trusted.key.Pub[:10]}, ProfileDefault},
		"level 65 under CNSA 2.0": {TrustedKey{Kty: KeyTypeAKP, Alg: AlgMLDSA65, Pub: signer.trusted.key.Pub}, ProfileCNSA2},
		"unsupported key type":    {TrustedKey{Kty: 3, Pub: signer.trusted.key.Pub}, ProfileDefault},
	} {
		_, err := NewTrustedSigner("mldsa-log", test.key, test.profile)
		require.Error(t, err, name)
	}
	_, err = NewTrustedSigner("", TrustedKey{Kty: KeyTypeAKP, Alg: AlgMLDSA65, Pub: signer.trusted.key.Pub}, ProfileDefault)
	require.Error(t, err, "a trusted signer is bound to a log")
	_, err = (TrustedSigner{}).KeyID()
	require.Error(t, err, "the zero value trusts nothing")
	require.Error(t, record.VerifySignatureWith(TrustedSigner{}))
}

func newEd25519Key(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, ed25519.SeedSize))
}

// key_id is the hex of a 32-byte key identifier, or of the 48-byte SHA-384
// thumbprint of the CNSA 2.0 profile, and nothing else.
func TestPayloadKeyIDLengths(t *testing.T) {
	for length, valid := range map[int]bool{16: false, 31: false, 32: true, 33: false, 47: false, 48: true, 49: false, 64: false} {
		_, err := (Payload{
			LogID: "log", KeyID: hex.EncodeToString(bytes.Repeat([]byte{0xab}, length)), MMRSize: 1,
			Root: hex.EncodeToString(bytes.Repeat([]byte{1}, 32)), Timestamp: time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC),
		}).CanonicalJSON()
		require.Equal(t, valid, err == nil, "key_id of %d bytes", length)
	}
}

// -8 and -19 keep their 32-byte raw-key kid and -49 its SHA-256 thumbprint: a 48-byte
// kid is the CNSA 2.0 ML-DSA-87 identifier only.
func TestParseRecordKidLengthFollowsTheAlgorithm(t *testing.T) {
	require.True(t, validKeyIDLength(-8, 32))
	require.False(t, validKeyIDLength(-8, 48))
	require.True(t, validKeyIDLength(AlgMLDSA65, 32))
	require.False(t, validKeyIDLength(AlgMLDSA65, 48))
	require.True(t, validKeyIDLength(AlgMLDSA87, 32))
	require.True(t, validKeyIDLength(AlgMLDSA87, 48))
	require.False(t, validKeyIDLength(-48, 32))
	require.True(t, validKeyIDLength(-19, 32))
	require.False(t, validKeyIDLength(-19, 48))
}

// A zero mldsa.PrivateKey is not a key; the constructor refuses it rather than panic.
func TestNewMLDSASignerRefusesAZeroKey(t *testing.T) {
	_, err := NewMLDSASigner(new(mldsa.PrivateKey), ProfileDefault)
	require.Error(t, err)
}

// The pre-02 "<log>#<size>" subject names the log itself in Ed25519 history
// only; on an ML-DSA checkpoint it is another log's subject.
func TestParseRecordReadsTheLegacySubjectAsAnotherLogForMLDSA(t *testing.T) {
	signer := newTestMLDSASigner(t, mldsa.MLDSA65(), ProfileDefault)
	payload, peak := testPayload(t, signer.KeyID())
	parsed, err := ParsePayload(payload)
	require.NoError(t, err)
	claims, err := encodeWireClaims(parsed, [][]byte{peak}, nil, nil, nil)
	require.NoError(t, err)
	message := cose.NewSign1Message()
	message.Headers.Protected.SetAlgorithm(cose.Algorithm(AlgMLDSA65))
	message.Headers.Protected[cose.HeaderLabelContentType] = ContentType
	message.Headers.Protected[cose.HeaderLabelKeyID] = signer.kid
	_, err = message.Headers.Protected.SetCWTClaims(cose.CWTClaims{cose.CWTClaimIssuer: parsed.LogID, cose.CWTClaimSubject: parsed.LogID + "#1"})
	require.NoError(t, err)
	message.Payload = claims
	require.NoError(t, message.Sign(rand.Reader, nil, mldsaCOSESigner{private: signer.private, alg: cose.Algorithm(AlgMLDSA65)}))
	encoded, err := message.MarshalCBOR()
	require.NoError(t, err)
	record, err := ParseRecord(encoded)
	require.NoError(t, err)
	require.Equal(t, parsed.LogID, record.Issuer)
	require.Equal(t, parsed.LogID+"\x1f"+parsed.LogID+"#1", record.LogID)
}

// Under the CNSA 2.0 profile the log is MMR_SHA384 (48-byte node values,
// -05 "The Log Structure"). This package builds MMR_SHA256 trees only, so the
// CNSA 2.0 signer refuses to sign one, and the read paths refuse a CNSA 2.0
// checkpoint over 32-byte peaks even when its signature and kid are right.
func TestCNSA2RefusesAnMMRSHA256Tree(t *testing.T) {
	cnsa := newTestMLDSASigner(t, mldsa.MLDSA87(), ProfileCNSA2)
	require.Len(t, cnsa.KeyID(), 96)
	payload, peak := testPayload(t, cnsa.KeyID())
	_, err := cnsa.SignCheckpoint(t.Context(), payload, [][]byte{peak}, nil, nil)
	require.True(t, IsSignatureError(err, "commitment-length"), "sign: got %v", err)

	payload, statement := forge(t, AlgMLDSA87, cnsa.kid, cnsa.private, cnsa.KeyID())
	_, err = VerifySignatureProfile(statement, cnsa.trusted.key, ProfileCNSA2)
	require.NoError(t, err, "the signature and kid alone are valid")
	require.True(t, IsSignatureError(cnsa.VerifyCheckpoint(payload, statement), "commitment-length"))
	record, err := ParseRecord(statement)
	require.NoError(t, err)
	require.True(t, IsSignatureError(record.VerifySignatureWith(trustedFor(t, cnsa, "mldsa-log")), "commitment-length"))
	require.NoError(t, CheckNodeValues(ProfileCNSA2, [][]byte{bytes.Repeat([]byte{1}, 48)}))

	// The width is read from the signed payload: emptying the exported peak
	// fields of a parsed record does not make 32-byte peaks pass.
	record.NewPeaks, record.PrevPeaks = nil, nil
	require.True(t, IsSignatureError(record.VerifySignatureWith(trustedFor(t, cnsa, "mldsa-log")), "commitment-length"))
}

// CheckCommitmentLengths counts only CBOR byte strings: an array of 48
// integers, which the decoder would convert to a []byte, is malformed.
func TestCheckCommitmentLengthsRequiresByteStrings(t *testing.T) {
	good := map[string]any{"log_size": uint64(1), "prev_size": uint64(0), "commitment": bytes.Repeat([]byte{1}, 48), "prev_commitment": []byte{}}
	enc := func(m map[string]any) []byte {
		b, err := cbor.Marshal(m)
		require.NoError(t, err)
		return b
	}
	require.NoError(t, CheckCommitmentLengths(enc(good), ProfileCNSA2))

	ints := make([]any, 48)
	for i := range ints {
		ints[i] = uint64(1)
	}
	bad := map[string]any{"log_size": uint64(1), "prev_size": uint64(0), "commitment": ints, "prev_commitment": []byte{}}
	require.True(t, IsSignatureError(CheckCommitmentLengths(enc(bad), ProfileCNSA2), "payload-malformed"))

	wrongCase := map[string]any{"log_size": uint64(1), "prev_size": uint64(0), "COMMITMENT": bytes.Repeat([]byte{1}, 48), "prev_commitment": []byte{}}
	require.True(t, IsSignatureError(CheckCommitmentLengths(enc(wrongCase), ProfileCNSA2), "payload-malformed"))
}

// VerifyCheckpoint is a default verifier for ML-DSA too.
func TestMLDSAVerifyCheckpointDoesNotPassTheEarlierForm(t *testing.T) {
	signer := newTestMLDSASigner(t, mldsa.MLDSA65(), ProfileDefault)
	payload, peak := testPayload(t, signer.KeyID())
	statement, err := signer.SignCheckpoint(t.Context(), payload, [][]byte{peak}, nil, nil)
	require.NoError(t, err)

	// The same checkpoint with its commitment in the -01 form, signed again.
	var message cose.Sign1Message
	require.NoError(t, unmarshalSign1(statement, &message))
	var claims map[string]any
	require.NoError(t, cbor.Unmarshal(message.Payload, &claims))
	mode, err := cbor.CanonicalEncOptions().EncMode()
	require.NoError(t, err)
	claims["commitment"], err = mode.Marshal([][]byte{peak})
	require.NoError(t, err)
	delete(claims, "leaf_count")
	message.Payload, err = mode.Marshal(claims)
	require.NoError(t, err)
	message.Signature = nil
	require.NoError(t, message.Sign(rand.Reader, nil, mldsaCOSESigner{private: signer.private, alg: cose.Algorithm(signer.alg)}))
	earlier, err := message.MarshalCBOR()
	require.NoError(t, err)

	require.ErrorIs(t, signer.VerifyCheckpoint(payload, earlier), ErrEarlierForm)
}
