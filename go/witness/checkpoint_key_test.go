// SPDX-License-Identifier: Apache-2.0

package witness

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"sync"
	"testing"

	"github.com/action-state-group/checkpointed-local-log/go/checkpoint"
	"github.com/stretchr/testify/require"
)

// The plain client sends an ML-DSA statement's public key in Checkpoint-Key,
// for the log's first and grown checkpoint, and sends no header for Ed25519.
func TestClientSendsCheckpointKeyForMLDSAOnly(t *testing.T) {
	var document struct {
		Logs []struct {
			Alg        int64    `json:"alg"`
			LogID      string   `json:"log_id"`
			PublicKey  string   `json:"public_key_hex"`
			Statements []string `json:"statements_hex"`
		} `json:"logs"`
	}
	raw, err := os.ReadFile("testdata/checkpoint_key.json")
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(raw, &document))
	require.Len(t, document.Logs, 3)

	var (
		mu   sync.Mutex
		sent [][]string
	)
	reset := func() {
		mu.Lock()
		defer mu.Unlock()
		sent = nil
	}
	seen := func() [][]string {
		mu.Lock()
		defer mu.Unlock()
		return sent
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		sent = append(sent, r.Header.Values(KeyHeader))
		mu.Unlock()
		w.WriteHeader(http.StatusTeapot)
	}))
	defer server.Close()
	plain, err := NewClient(server.URL, nil, 0)
	require.NoError(t, err)

	for _, log := range document.Logs {
		public, err := hex.DecodeString(log.PublicKey)
		require.NoError(t, err)
		key := checkpoint.TrustedKey{Kty: checkpoint.KeyTypeAKP, Alg: log.Alg, Pub: public}
		if log.Alg == checkpoint.AlgEdDSA {
			key = checkpoint.TrustedKey{Kty: checkpoint.KeyTypeOKP, Crv: checkpoint.CurveEd25519, Pub: public}
		}
		signer, err := checkpoint.NewTrustedSigner(log.LogID, key, checkpoint.ProfileDefault)
		require.NoError(t, err)
		other, err := checkpoint.NewTrustedSigner("another-log", key, checkpoint.ProfileDefault)
		require.NoError(t, err)
		for _, encoded := range log.Statements {
			statement, err := hex.DecodeString(encoded)
			require.NoError(t, err)

			reset()
			_, err = plain.WithTrustedSigners(other, signer).Submit(t.Context(), statement)
			var refused *HTTPError
			require.ErrorAs(t, err, &refused)
			want := []string(nil)
			if log.Alg != checkpoint.AlgEdDSA {
				want = []string{base64.RawURLEncoding.EncodeToString(public)}
			}
			require.Equal(t, [][]string{want}, seen(), log.LogID)

			// A key trusted only for another log is refused before any request.
			reset()
			_, err = plain.WithTrustedSigners(other).Submit(t.Context(), statement)
			require.ErrorIs(t, err, ErrSignerNotTrusted)
			require.Empty(t, seen())

			if log.Alg == checkpoint.AlgEdDSA {
				reset()
				_, err = plain.Submit(t.Context(), statement)
				require.ErrorAs(t, err, &refused)
				require.Equal(t, [][]string{nil}, seen())
			}
		}
		returned := signer.PublicKey()
		returned[0] ^= 1
		require.Equal(t, public, signer.PublicKey(), "PublicKey returns a copy")
	}
}

// The SCRAPI client sends an ML-DSA statement's public key in Checkpoint-Key
// on the POST /entries only, never on a poll of the Location, sends none for
// Ed25519, and refuses a key trusted only for another log before any request.
func TestSCRAPIClientSendsCheckpointKeyForMLDSAOnPostOnly(t *testing.T) {
	var document struct {
		Logs []struct {
			Alg        int64    `json:"alg"`
			LogID      string   `json:"log_id"`
			PublicKey  string   `json:"public_key_hex"`
			Statements []string `json:"statements_hex"`
		} `json:"logs"`
	}
	raw, err := os.ReadFile("testdata/checkpoint_key.json")
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(raw, &document))

	type request struct {
		method string
		keys   []string
	}
	var (
		mu   sync.Mutex
		sent []request
	)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		sent = append(sent, request{r.Method, r.Header.Values(KeyHeader)})
		mu.Unlock()
		if r.Method == http.MethodPost {
			w.Header().Set("Location", "/r")
			w.WriteHeader(http.StatusSeeOther)
			return
		}
		w.WriteHeader(http.StatusTeapot)
	}))
	defer server.Close()
	scrapi, err := NewSCRAPIClient(server.URL, nil, 0)
	require.NoError(t, err)

	for _, log := range document.Logs {
		public, err := hex.DecodeString(log.PublicKey)
		require.NoError(t, err)
		key := checkpoint.TrustedKey{Kty: checkpoint.KeyTypeAKP, Alg: log.Alg, Pub: public}
		if log.Alg == checkpoint.AlgEdDSA {
			key = checkpoint.TrustedKey{Kty: checkpoint.KeyTypeOKP, Crv: checkpoint.CurveEd25519, Pub: public}
		}
		signer, err := checkpoint.NewTrustedSigner(log.LogID, key, checkpoint.ProfileDefault)
		require.NoError(t, err)
		other, err := checkpoint.NewTrustedSigner("another-log", key, checkpoint.ProfileDefault)
		require.NoError(t, err)
		for _, encoded := range log.Statements {
			statement, err := hex.DecodeString(encoded)
			require.NoError(t, err)

			mu.Lock()
			sent = nil
			mu.Unlock()
			_, err = scrapi.WithTrustedSigners(signer).Submit(t.Context(), statement)
			var refused *HTTPError
			require.ErrorAs(t, err, &refused)
			want := []string(nil)
			if log.Alg != checkpoint.AlgEdDSA {
				want = []string{base64.RawURLEncoding.EncodeToString(public)}
			}
			mu.Lock()
			require.Equal(t, []request{{http.MethodPost, want}, {http.MethodGet, nil}}, sent, log.LogID)
			sent = nil
			mu.Unlock()

			_, err = scrapi.WithTrustedSigners(other).Submit(t.Context(), statement)
			require.ErrorIs(t, err, ErrSignerNotTrusted)
			mu.Lock()
			require.Empty(t, sent)
			mu.Unlock()
		}
	}
}
