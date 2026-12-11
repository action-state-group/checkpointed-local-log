package checkpoint_test

import (
	"bytes"
	"crypto/mldsa"
	"encoding/hex"
	"os"
	"testing"

	"github.com/action-state-group/checkpointed-local-log/go/checkpoint"
	"github.com/fxamacker/cbor/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const unorderedMLDSAStatement = "ml-dsa-65 signed over an unordered header"

// The shared vectors hold an ML-DSA-65 checkpoint whose protected header is
// signed in descending label order. generate_outcome.py cannot sign ML-DSA
// deterministically, so it carries the bytes and this test rebuilds them.
func TestUnorderedMLDSAVectorIsReproducible(t *testing.T) {
	vectors := readOutcomeVectors(t)
	source, err := hex.DecodeString(vectors.Statements["ml-dsa-65 valid"])
	require.NoError(t, err)
	var tag cbor.RawTag
	require.NoError(t, cbor.Unmarshal(source, &tag))
	var parts []any
	require.NoError(t, cbor.Unmarshal(tag.Content, &parts))
	payload := parts[2].([]byte)
	record, err := checkpoint.ParseRecord(source)
	require.NoError(t, err)

	private, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), bytes.Repeat([]byte{0x65}, mldsa.PrivateKeySize))
	require.NoError(t, err)
	key, err := checkpoint.RawTrustedKey(private.PublicKey().Bytes())
	require.NoError(t, err)
	kid, err := checkpoint.KeyID(key, checkpoint.ProfileDefault)
	require.NoError(t, err)

	encode := func(value any) []byte {
		mode, err := cbor.CanonicalEncOptions().EncMode()
		require.NoError(t, err)
		data, err := mode.Marshal(value)
		require.NoError(t, err)
		return data
	}
	// A four-entry map written as 15, 4, 3, 1.
	protected := []byte{0xa4}
	for _, entry := range []struct {
		label int64
		value any
	}{
		{15, map[int64]any{1: record.LogID, 2: record.LogID}},
		{4, kid},
		{3, checkpoint.ContentType},
		{1, checkpoint.AlgMLDSA65},
	} {
		protected = append(protected, encode(entry.label)...)
		protected = append(protected, encode(entry.value)...)
	}
	signature, err := private.SignDeterministic(encode([]any{"Signature1", protected, []byte{}, payload}), &mldsa.Options{})
	require.NoError(t, err)
	statement := append([]byte{0xd2}, encode([]any{protected, map[int64]any{}, payload, signature})...)

	if out := os.Getenv("DUMP_UNORDERED"); out != "" {
		require.NoError(t, os.WriteFile(out, []byte(hex.EncodeToString(statement)+"\n"+hex.EncodeToString(private.PublicKey().Bytes())+"\n"), 0o600))
	}
	assert.Equal(t, hex.EncodeToString(statement), vectors.Statements[unorderedMLDSAStatement])
	assert.Equal(t, hex.EncodeToString(private.PublicKey().Bytes()), vectors.Keys["ml-dsa-65 unordered"].PublicKey)
	assert.Equal(t, record.LogID, vectors.Keys["ml-dsa-65 unordered"].LogID)
}
