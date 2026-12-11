// SPDX-License-Identifier: Apache-2.0

package witness

import (
	"crypto/ed25519"
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/action-state-group/checkpointed-local-log/go/checkpoint"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// An empty, non-nil list trusts nothing, as in checkpoint.StatementOutcome;
// only a nil one leaves an Ed25519 checkpoint to its own key.
func TestAnEmptyTrustedSignerListTrustsNothing(t *testing.T) {
	statement := checkpointStatement(t)
	none := []checkpoint.TrustedSigner{}
	require.Equal(t, checkpoint.OutcomeNoCoveringKey, checkpoint.StatementOutcome(statement, none))

	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests++
		w.WriteHeader(http.StatusInternalServerError)
	}))
	t.Cleanup(server.Close)
	plain, err := NewClient(server.URL, server.Client(), 0)
	require.NoError(t, err)
	_, err = plain.WithTrustedSigners(none...).Submit(t.Context(), statement)
	require.ErrorIs(t, err, ErrSignerNotTrusted)
	require.Zero(t, requests)
	// No argument is a nil list: the statement is sent.
	_, err = plain.WithTrustedSigners().Submit(t.Context(), statement)
	require.Error(t, err)
	require.NotErrorIs(t, err, ErrSignerNotTrusted)
	require.Equal(t, 1, requests)

	service := newSCRAPIService(t, "created")
	_, err = service.client(t).WithTrustedSigners(none...).Submit(t.Context(), statement)
	require.ErrorIs(t, err, ErrSignerNotTrusted)
	require.Empty(t, service.received)
	_, err = service.client(t).WithTrustedSigners().Submit(t.Context(), statement)
	require.NoError(t, err)
	require.Len(t, service.received, 1)

	authority, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	verifier, err := NewReceiptVerifier(authority)
	require.NoError(t, err)
	receipt := Receipt{Bytes: []byte("receipt"), EntryHashScheme: EntryHashSchemeCheckpointDigest, TreeSize: 1}
	require.ErrorIs(t, verifier.WithTrustedSigners(none...).Verify(statement, receipt), ErrSignerNotTrusted)
	// Past the signature, to the receipt, which is not one.
	assert.NotErrorIs(t, verifier.WithTrustedSigners().Verify(statement, receipt), ErrSignerNotTrusted)
}

// No key would make a malformed statement verify, so an empty list does not
// report it as one waiting for a key.
func TestAMalformedStatementIsNotAnUntrustedSigner(t *testing.T) {
	statement := checkpointStatement(t)
	record, err := checkpoint.ParseRecord(statement)
	require.NoError(t, err)
	err = verifyCheckpointSignature(statement[:len(statement)-1], record, []checkpoint.TrustedSigner{})
	require.Error(t, err)
	require.NotErrorIs(t, err, ErrSignerNotTrusted)
}

func TestDeliveryRunnerKeepsARowUnderAnEmptyListRetryable(t *testing.T) {
	store, now, _, _ := pendingRotatedStore(t)
	config := DefaultDeliveryConfig()
	config.TrustedSigners = []checkpoint.TrustedSigner{}
	runner, err := NewDeliveryRunner(config, store,
		map[string]Submitter{"anchor": fakeSubmitter{}},
		map[string]Verifier{"anchor": fakeVerifier{}})
	require.NoError(t, err)
	completed, err := runner.RunOnce(t.Context(), now.Add(time.Second), 2)
	require.NoError(t, err)
	require.Zero(t, completed)
	for _, row := range receiptRows(t, store) {
		assert.Nil(t, row.Receipt)
		assert.False(t, row.Permanent)
	}
}
