package checkpoint

import (
	"crypto/mldsa"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/stretchr/testify/require"
)

// The -03 checkpoint signature vectors (cll-03-signature-vectors/): every
// valid case verifies under its profile and every negative case fails with
// the code it names.
type sigVectors struct {
	RFC9964Kids []struct {
		Alg  int64  `json:"alg"`
		Seed string `json:"seed"`
		Kid  string `json:"kid"`
	} `json:"rfc9964_kids"`
	Payloads []struct {
		ID  string `json:"id"`
		Hex string `json:"payload_hex"`
	} `json:"payloads"`
	Cases []struct {
		ID      string `json:"id"`
		Profile string `json:"profile"`
		Payload string `json:"payload"`
		Alg     int64  `json:"alg"`
		Key     struct {
			Kty int64  `json:"kty"`
			Alg int64  `json:"alg"`
			Crv int64  `json:"crv"`
			Pub string `json:"pub"`
		} `json:"key"`
		Kid    string `json:"kid"`
		SigLen int    `json:"signature_length"`
		Cose   string `json:"cose_hex"`
		Expect string `json:"expect"`
	} `json:"cases"`
}

// checkpointRefusals are the two refusals suggested by Justin Dobson
// (checkpointed-local-log #304), each with the reason VerifyWire02 gives.
var checkpointRefusals = map[string]string{
	"claims-missing":            "CWT claims are missing",
	"payload-not-deterministic": "not in its shortest form",
}

func loadSigVectors(t *testing.T) sigVectors {
	t.Helper()
	contents, err := os.ReadFile("testdata/cll03_signature_vectors.json")
	require.NoError(t, err)
	var v sigVectors
	require.NoError(t, json.Unmarshal(contents, &v))
	require.NotEmpty(t, v.Cases)
	return v
}

func unhexT(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	require.NoError(t, err)
	return b
}

func TestCLL03SignatureVectors(t *testing.T) {
	v := loadSigVectors(t)
	payloads := map[string][]byte{}
	for _, p := range v.Payloads {
		payloads[p.ID] = unhexT(t, p.Hex)
	}
	profiles := map[string]SignatureProfile{"default": ProfileDefault, "cnsa2": ProfileCNSA2}
	seen := map[string]bool{}
	for _, c := range v.Cases {
		t.Run(c.ID, func(t *testing.T) {
			profile, ok := profiles[c.Profile]
			require.True(t, ok, c.Profile)
			key := TrustedKey{Kty: c.Key.Kty, Alg: c.Key.Alg, Crv: c.Key.Crv, Pub: unhexT(t, c.Key.Pub)}
			payload, err := VerifySignatureProfile(unhexT(t, c.Cose), key, profile)
			if reason, ok := checkpointRefusals[c.Expect]; ok {
				// Checks 1 and 2 of "Checking a Checkpoint" follow the signature
				// rules: the signature layer passes and the -03 checkpoint
				// verifier refuses, for that reason.
				require.NoError(t, err)
				require.Equal(t, payloads[c.Payload], payload)
				_, err = VerifyWire02(unhexT(t, c.Cose), key.Pub)
				require.ErrorContains(t, err, reason)
				return
			}
			if err == nil {
				err = CheckCommitmentLengths(payload, profile)
			}
			if c.Expect == "valid" {
				require.NoError(t, err)
				require.Equal(t, payloads[c.Payload], payload)
				kid, err := KeyID(key, profile)
				require.NoError(t, err)
				require.Equal(t, c.Kid, hex.EncodeToString(kid))
				require.Equal(t, SignatureLength(c.Alg), c.SigLen)
				return
			}
			require.Error(t, err)
			require.True(t, IsSignatureError(err, c.Expect), "got %v, want %s", err, c.Expect)
		})
		seen[c.Expect] = true
	}
	for _, code := range []string{"valid", "alg-not-accepted", "alg-key-mismatch", "kid-mismatch", "signature-length", "signature-invalid", "commitment-length", "claims-missing", "payload-not-deterministic"} {
		require.True(t, seen[code], "no vector exercises %s", code)
	}
}

// RFC 9964 Appendix A.2 gives the kid of the all-zero-seed key of each
// parameter set; KeyID must reproduce them.
func TestKeyIDReproducesRFC9964Examples(t *testing.T) {
	v := loadSigVectors(t)
	require.Len(t, v.RFC9964Kids, 3)
	params := map[int64]mldsa.Parameters{-48: mldsa.MLDSA44(), AlgMLDSA65: mldsa.MLDSA65(), AlgMLDSA87: mldsa.MLDSA87()}
	for _, k := range v.RFC9964Kids {
		sk, err := mldsa.NewPrivateKey(params[k.Alg], unhexT(t, k.Seed))
		require.NoError(t, err)
		kid, err := KeyID(TrustedKey{Kty: KeyTypeAKP, Alg: k.Alg, Pub: sk.PublicKey().Bytes()}, ProfileDefault)
		require.NoError(t, err)
		require.Equal(t, k.Kid, hex.EncodeToString(kid))
	}
}

// A valid vector with only its COSE tag changed or removed is malformed.
func TestSignatureProfileRequiresSign1Tag(t *testing.T) {
	v := loadSigVectors(t)
	c := v.Cases[0]
	require.Equal(t, "valid", c.Expect)
	key := TrustedKey{Kty: c.Key.Kty, Alg: c.Key.Alg, Crv: c.Key.Crv, Pub: unhexT(t, c.Key.Pub)}
	statement := unhexT(t, c.Cose)
	require.Equal(t, byte(0xd2), statement[0])
	_, err := VerifySignatureProfile(statement, key, ProfileDefault)
	require.NoError(t, err)
	wrongTag := append([]byte{0xd3}, statement[1:]...)
	_, err = VerifySignatureProfile(wrongTag, key, ProfileDefault)
	require.True(t, IsSignatureError(err, "cose-malformed"), "tag 19: got %v", err)
	_, err = VerifySignatureProfile(statement[1:], key, ProfileDefault)
	require.True(t, IsSignatureError(err, "cose-malformed"), "untagged: got %v", err)
}

func TestSignatureProfileRefusesMalformed(t *testing.T) {
	key := TrustedKey{Kty: KeyTypeOKP, Crv: CurveEd25519, Pub: make([]byte, 32)}
	for name, blob := range map[string]string{
		"empty":             "",
		"untagged":          "8443a10127a0f6f6",
		"wrong-tag":         "d38443a10127a040f6",
		"three-elements":    "d28343a10127a040",
		"indefinite-array":  "d29f43a10127a04040ff",
		"protected-not-map": "d2844101a04040",
	} {
		t.Run(name, func(t *testing.T) {
			_, err := VerifySignatureProfile(unhexT(t, blob), key, ProfileDefault)
			require.True(t, IsSignatureError(err, "cose-malformed"), "got %v", err)
		})
	}
}

func TestCheckCommitmentLengthsRefusesMalformed(t *testing.T) {
	for name, claims := range map[string]map[string]any{
		"not-mmr-size":    {"log_size": uint64(2), "prev_size": uint64(0), "commitment": make([]byte, 32), "prev_commitment": []byte{}},
		"no-commitment":   {"log_size": uint64(1), "prev_size": uint64(0), "prev_commitment": []byte{}},
		"no-prev-size":    {"log_size": uint64(1), "commitment": make([]byte, 32), "prev_commitment": []byte{}},
		"text-commitment": {"log_size": uint64(1), "prev_size": uint64(0), "commitment": "x", "prev_commitment": []byte{}},
	} {
		t.Run(name, func(t *testing.T) {
			payload, err := canonicalCBOR.Marshal(claims)
			require.NoError(t, err)
			require.True(t, IsSignatureError(CheckCommitmentLengths(payload, ProfileDefault), "payload-malformed"))
		})
	}
	ok, err := canonicalCBOR.Marshal(map[string]any{"log_size": uint64(1), "prev_size": uint64(0), "commitment": make([]byte, 48), "prev_commitment": []byte{}})
	require.NoError(t, err)
	require.NoError(t, CheckCommitmentLengths(ok, ProfileCNSA2))
	require.True(t, IsSignatureError(CheckCommitmentLengths(ok, ProfileDefault), "commitment-length"))
}
