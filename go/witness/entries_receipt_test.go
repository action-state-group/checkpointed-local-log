package witness

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/action-state-group/checkpointed-local-log/go/checkpoint"
	"github.com/stretchr/testify/require"
)

// A POST /entries Receipt names no entry hash scheme. It verifies, asserts no
// continuity without cll-continuity, and so counts as zero.
func TestReceiptVerifierAcceptsAnEntriesReceiptThatAssertsNothing(t *testing.T) {
	service := newSCRAPIService(t, "created")
	statement := checkpointStatement(t)
	receipt, err := service.client(t).Submit(t.Context(), statement)
	require.NoError(t, err)
	require.Empty(t, receipt.EntryHashScheme)

	pinned, err := NewReceiptVerifier(service.key.Public().(ed25519.PublicKey))
	require.NoError(t, err)
	for name, scheme := range map[string]string{"absent": "", "unknown": "another"} {
		t.Run(name, func(t *testing.T) {
			hinted := receipt
			hinted.EntryHashScheme = scheme
			require.NoError(t, pinned.Verify(statement, hinted))
			continuity, err := pinned.Continuity(statement, hinted)
			require.NoError(t, err)
			require.Equal(t, ContinuityNotAsserted, continuity)
		})
	}
	legacy := receipt
	legacy.EntryHashScheme = EntryHashSchemeCheckpointDigest
	require.ErrorContains(t, pinned.Verify(statement, legacy), "entry hash does not bind")
}

type reasonTransport struct{ next http.RoundTripper }

func (r reasonTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	response, err := r.next.RoundTrip(request)
	if err == nil {
		response.Header.Set(continuityReasonHeader, "why")
	}
	return response, err
}

func TestSCRAPIClientHandsBackTheUnsignedReason(t *testing.T) {
	for _, mode := range []string{"created", "refused"} {
		t.Run(mode, func(t *testing.T) {
			service := newSCRAPIService(t, mode)
			client := service.client(t)
			client.http.Transport = reasonTransport{client.http.Transport}
			receipt, err := client.Submit(t.Context(), checkpointStatement(t))
			if mode == "created" {
				require.NoError(t, err)
				require.Equal(t, "why", receipt.UnsignedWitnessReason)
				return
			}
			var refused *HTTPError
			require.ErrorAs(t, err, &refused)
			require.Equal(t, "why", refused.UnsignedWitnessReason)
		})
	}
}

// The delivery runner keeps a POST /entries Receipt, without the witness's
// unsigned reason, and that Receipt counts as zero.
func TestDeliveryRunnerKeepsAnEntriesReceiptWithoutTheReason(t *testing.T) {
	store, now := pendingStore(t, []string{"anchor"})
	service := newSCRAPIService(t, "created")
	client := service.client(t)
	client.http.Transport = reasonTransport{client.http.Transport}
	public := service.key.Public().(ed25519.PublicKey)
	verifier, err := NewReceiptVerifier(public)
	require.NoError(t, err)
	runner, err := NewDeliveryRunner(DefaultDeliveryConfig(), store,
		map[string]Submitter{"anchor": client}, map[string]Verifier{"anchor": verifier})
	require.NoError(t, err)
	completed, err := runner.RunOnce(t.Context(), now, 1)
	require.NoError(t, err)
	require.Equal(t, 1, completed)

	row := receiptRows(t, store)[0]
	require.NotNil(t, row.Receipt)
	stored, err := json.Marshal(row)
	require.NoError(t, err)
	require.NotContains(t, string(stored), "UnsignedWitnessReason")
	require.Equal(t, []string{notCountableMark}, row.Marks.Names)

	record, err := checkpoint.ParseRecord(row.Checkpoint)
	require.NoError(t, err)
	producer, err := hex.DecodeString(record.KeyID)
	require.NoError(t, err)
	result, err := CountReceipts(row.Checkpoint,
		[]ContinuityReceipt{{ServiceID: "anchor", Receipt: row.Receipt.Bytes}},
		[]ContinuityService{{ID: "anchor", PublicKey: public}},
		ContinuityPolicy{Allowance: 60, MaxCadence: 3600, DefaultCadence: 3600},
		producer, now.Unix())
	require.NoError(t, err)
	require.Empty(t, result.Counted)
	require.Len(t, result.Refused, 1)
	require.Contains(t, result.Refused[0].Reason, "continuity")
}

// A caller's own mark of the runner's name neither stays nor survives as a
// second copy, and a full list still takes the runner's.
func TestCountableNames(t *testing.T) {
	kept, err := countableNames([]string{"a", notCountableMark}, fakeVerifier{}, nil, Receipt{})
	require.NoError(t, err)
	require.Equal(t, []string{"a"}, kept)
	full := []string{"a", "b", "c", "d", "e", "f", "g", "h"}
	service := newSCRAPIService(t, "created")
	statement := checkpointStatement(t)
	receipt, err := service.client(t).Submit(t.Context(), statement)
	require.NoError(t, err)
	verifier, err := NewReceiptVerifier(service.key.Public().(ed25519.PublicKey))
	require.NoError(t, err)
	marked, err := countableNames(full, verifier, statement, receipt)
	require.NoError(t, err)
	require.Equal(t, append(full[:7:7], notCountableMark), marked)
}

// The checkpoint digest form verifies without the scheme member, as with it.
func TestReceiptVerifierReadsADigestReceiptWithoutAScheme(t *testing.T) {
	service := newSCRAPIService(t, "created")
	statement := checkpointStatement(t)
	record, err := checkpoint.ParseRecord(statement)
	require.NoError(t, err)
	entry, err := record.EntryHash()
	require.NoError(t, err)
	receipt := Receipt{Bytes: service.receipt(entry), EntryHash: hex.EncodeToString(entry), LeafIndex: 2, TreeSize: 3}
	pinned, err := NewReceiptVerifier(service.key.Public().(ed25519.PublicKey))
	require.NoError(t, err)
	require.NoError(t, pinned.Verify(statement, receipt))
}
