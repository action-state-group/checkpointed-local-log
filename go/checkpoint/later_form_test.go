// SPDX-License-Identifier: Apache-2.0

package checkpoint

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

func TestLaterFormVectors(t *testing.T) {
	data, err := os.ReadFile("../../checkpoint-conformance-vectors/later-form-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors struct {
		Cases []struct {
			Name     string `json:"name"`
			COSEHex  string `json:"cose_hex"`
			Expected string `json:"expected"`
			Keys     []struct {
				LogID     string `json:"log_id"`
				PublicHex string `json:"public_key_hex"`
			} `json:"keys"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(data, &vectors); err != nil || len(vectors.Cases) == 0 {
		t.Fatalf("read vectors: %v", err)
	}
	for _, c := range vectors.Cases {
		statement, err := hex.DecodeString(c.COSEHex)
		if err != nil {
			t.Fatal(err)
		}
		var trusted []TrustedSigner
		if c.Keys != nil {
			trusted = []TrustedSigner{}
		}
		for _, k := range c.Keys {
			public, err := hex.DecodeString(k.PublicHex)
			if err != nil {
				t.Fatal(err)
			}
			signer, err := NewTrustedSigner(k.LogID, TrustedKey{Kty: KeyTypeOKP, Crv: CurveEd25519, Pub: public}, ProfileDefault)
			if err != nil {
				t.Fatal(err)
			}
			trusted = append(trusted, signer)
		}
		if got := StatementOutcome(statement, trusted); string(got) != c.Expected {
			t.Errorf("%s: %s, want %s", c.Name, got, c.Expected)
		}
		// The label never makes a statement readable.
		if _, err := ParseRecord(statement); err == nil {
			t.Errorf("%s: ParseRecord accepted it", c.Name)
		}
	}
}
