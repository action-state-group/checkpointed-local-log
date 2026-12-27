// SPDX-License-Identifier: Apache-2.0

package checkpoint_test

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/action-state-group/checkpointed-local-log/go/checkpoint"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type outcomeVectors struct {
	Keys map[string]struct {
		LogID     string `json:"log_id"`
		PublicKey string `json:"public_key_hex"`
	} `json:"keys"`
	Statements map[string]string `json:"statements"`
	Cases      []struct {
		Name      string             `json:"name"`
		Statement string             `json:"statement"`
		Keys      *[]string          `json:"keys"`
		Expected  checkpoint.Outcome `json:"expected"`
		Rust020   bool               `json:"rust_0_2_0_order"`
	} `json:"cases"`
	OrderOnlyFields map[string]struct {
		LogID    string  `json:"log_id"`
		KeyID    string  `json:"key_id"`
		LogSize  uint64  `json:"log_size"`
		PrevSize uint64  `json:"prev_size"`
		IssuedAt string  `json:"issued_at"`
		Root     string  `json:"root"`
		PrevRoot string  `json:"prev_root"`
		Cadence  *uint64 `json:"cadence"`
	} `json:"order_only_fields"`
	SignedFields map[string]struct {
		LogID    string `json:"log_id"`
		KeyID    string `json:"key_id"`
		Alg      int64  `json:"alg"`
		LogSize  uint64 `json:"log_size"`
		PrevSize uint64 `json:"prev_size"`
		IssuedAt string `json:"issued_at"`
	} `json:"signed_fields"`
	Cadence map[string]struct {
		Value   *uint64 `json:"value"`
		Invalid bool    `json:"invalid"`
	} `json:"cadence"`
	EntryHashes map[string]string `json:"entry_hashes"`
}

func readOutcomeVectors(t *testing.T) outcomeVectors {
	t.Helper()
	data, err := os.ReadFile("../../checkpoint-conformance-vectors/outcome-vectors.json")
	require.NoError(t, err)
	var vectors outcomeVectors
	require.NoError(t, json.Unmarshal(data, &vectors))
	require.NotEmpty(t, vectors.Cases)
	return vectors
}

// signers is nil for a null key list and non-nil, possibly empty, otherwise.
func (v outcomeVectors) signers(t *testing.T, names *[]string) []checkpoint.TrustedSigner {
	t.Helper()
	if names == nil {
		return nil
	}
	signers := []checkpoint.TrustedSigner{}
	for _, name := range *names {
		public, err := hex.DecodeString(v.Keys[name].PublicKey)
		require.NoError(t, err)
		key, err := checkpoint.RawTrustedKey(public)
		require.NoError(t, err)
		signer, err := checkpoint.NewTrustedSigner(v.Keys[name].LogID, key, checkpoint.ProfileDefault)
		require.NoError(t, err)
		signers = append(signers, signer)
	}
	return signers
}

// accepts is what the existing verifier says of the same statement and keys.
func accepts(statement []byte, signers []checkpoint.TrustedSigner) bool {
	record, err := checkpoint.ParseRecord(statement)
	if err != nil {
		return false
	}
	if signers == nil {
		return record.VerifySignature() == nil
	}
	for _, signer := range signers {
		if record.VerifySignatureWith(signer) == nil {
			return true
		}
	}
	return false
}

// namedReadAccepts is the named read of the -01 form, with a key list or
// without one.
func namedReadAccepts(statement []byte, signers []checkpoint.TrustedSigner) bool {
	record, err := checkpoint.ParseRecord(statement)
	if err != nil {
		return false
	}
	if signers == nil {
		return record.VerifyEarlierFormSignature() == nil
	}
	return slices.ContainsFunc(signers, func(signer checkpoint.TrustedSigner) bool {
		return record.VerifyEarlierFormSignatureWith(signer) == nil
	})
}

func TestStatementOutcomeVectors(t *testing.T) {
	vectors := readOutcomeVectors(t)
	for _, c := range vectors.Cases {
		t.Run(c.Name, func(t *testing.T) {
			statement, err := hex.DecodeString(vectors.Statements[c.Statement])
			require.NoError(t, err)
			signers := vectors.signers(t, c.Keys)
			assert.Equal(t, c.Expected, checkpoint.StatementOutcome(statement, signers))
			assert.Equal(t, c.Expected == checkpoint.OutcomeEarlierForm, namedReadAccepts(statement, signers))
			detail := checkpoint.StatementOutcomeDetail(statement, signers)
			assert.Equal(t, c.Expected, detail.Outcome)
			if detail.Claims != nil {
				// A record read with the order ignored verifies nowhere.
				assert.Error(t, detail.Claims.VerifySignature())
				assert.Error(t, detail.Claims.VerifyEarlierFormSignature())
			}
			assert.Equal(t, c.Rust020, detail.Rust020Order)
			// An order-only statement returns its claims as signed; no other
			// outcome returns any.
			if fields, ok := vectors.OrderOnlyFields[c.Statement]; ok && c.Expected == checkpoint.OutcomeClaimsNotDeterministic {
				require.NotNil(t, detail.Claims)
				assert.Equal(t, fields.LogID, detail.Claims.LogID)
				assert.Equal(t, fields.KeyID, detail.Claims.KeyID)
				assert.Equal(t, fields.LogSize, detail.Claims.MMRSize)
				assert.Equal(t, fields.PrevSize, detail.Claims.PrevSize)
				assert.Equal(t, fields.IssuedAt, detail.ClaimsIssuedAt)
				assert.Equal(t, fields.Root, detail.Claims.Root)
				assert.Equal(t, fields.PrevRoot, detail.Claims.PrevRoot)
				assert.Equal(t, fields.Cadence, detail.Claims.Cadence)
			} else {
				assert.Nil(t, detail.Claims)
				assert.Empty(t, detail.ClaimsIssuedAt)
			}
			// The outcome only names the reason: it is "verified" exactly when
			// the existing verifier accepts.
			assert.Equal(t, c.Expected == checkpoint.OutcomeVerified, accepts(statement, signers))
		})
	}
}

func TestParseRecordReturnsTheSignedFields(t *testing.T) {
	vectors := readOutcomeVectors(t)
	require.NotEmpty(t, vectors.SignedFields)
	for name, want := range vectors.SignedFields {
		statement, err := hex.DecodeString(vectors.Statements[name])
		require.NoError(t, err)
		record, err := checkpoint.ParseRecord(statement)
		require.NoError(t, err, name)
		require.NoError(t, record.VerifySignature(), name)
		assert.Equal(t, want.LogID, record.LogID, name)
		assert.Equal(t, want.KeyID, record.KeyID, name)
		assert.Equal(t, want.Alg, record.Alg, name)
		assert.Equal(t, want.LogSize, record.MMRSize, name)
		assert.Equal(t, want.PrevSize, record.PrevSize, name)
		assert.Equal(t, want.IssuedAt, record.Timestamp.Format(time.RFC3339Nano), name)
	}
}

func TestParseRecordReturnsTheCadence(t *testing.T) {
	vectors := readOutcomeVectors(t)
	require.NotEmpty(t, vectors.Cadence)
	for name, want := range vectors.Cadence {
		statement, err := hex.DecodeString(vectors.Statements[name])
		require.NoError(t, err)
		record, err := checkpoint.ParseRecord(statement)
		require.NoError(t, err, name)
		assert.Equal(t, want.Value, record.Cadence, name)
		assert.Equal(t, want.Invalid, record.CadenceInvalid, name)
	}
}

func TestStatementOutcomeOfNoStatement(t *testing.T) {
	assert.Equal(t, checkpoint.OutcomeMalformed, checkpoint.StatementOutcome(nil, nil))
	assert.Equal(t, checkpoint.OutcomeMalformed, checkpoint.StatementOutcome(nil, []checkpoint.TrustedSigner{}))
}

// The entry hash covers issued_at as the signed text, so a non-UTC offset or a
// fraction past nanoseconds hashes as in the other libraries, and a record read
// again from its stored bytes hashes the same.
func TestEntryHashCoversIssuedAtAsSigned(t *testing.T) {
	vectors := readOutcomeVectors(t)
	require.NotEmpty(t, vectors.EntryHashes)
	for name, want := range vectors.EntryHashes {
		statement, err := hex.DecodeString(vectors.Statements[name])
		require.NoError(t, err)
		for range 2 {
			record, err := checkpoint.ParseRecord(statement)
			require.NoError(t, err, name)
			entry, err := record.EntryHash()
			require.NoError(t, err, name)
			assert.Equal(t, want, hex.EncodeToString(entry), name)
		}
	}
}

// Key order alone, with a signature that holds under a covering key, is named;
// nothing else is, and the existing verifier still refuses it.
func TestStatementOutcomeNamesClaimsOutOfKeyOrder(t *testing.T) {
	vectors := readOutcomeVectors(t)
	decode := func(name string) []byte {
		statement, err := hex.DecodeString(vectors.Statements[name])
		require.NoError(t, err, name)
		return statement
	}
	unordered := decode("ed25519 claims out of order")
	keyed := vectors.signers(t, &[]string{"ed25519"})
	assert.Equal(t, checkpoint.OutcomeClaimsNotDeterministic, checkpoint.StatementOutcome(unordered, nil))
	assert.Equal(t, checkpoint.OutcomeClaimsNotDeterministic, checkpoint.StatementOutcome(unordered, keyed))
	assert.False(t, accepts(unordered, nil))
	assert.False(t, accepts(unordered, keyed))
	_, err := checkpoint.ParseRecord(unordered)
	assert.Error(t, err)

	for name, signers := range map[string][]checkpoint.TrustedSigner{
		"ed25519 claims out of order":                                    {},
		"ed25519 claims out of order with a flipped signature":           nil,
		"ed25519 claims out of order with a repeated claim":              keyed,
		"ed25519 grown claims out of order with a broken proof":          keyed,
		"ed25519 unknown claim holding a tag holding a repeated map key": keyed,
	} {
		assert.Equal(t, checkpoint.OutcomeMalformed, checkpoint.StatementOutcome(decode(name), signers), name)
	}
	other := vectors.signers(t, &[]string{"ed25519 for another log"})
	assert.Equal(t, checkpoint.OutcomeMalformed, checkpoint.StatementOutcome(unordered, other))
}
