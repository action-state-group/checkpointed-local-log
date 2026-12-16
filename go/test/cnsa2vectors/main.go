// Command cnsa2vectors writes cnsa2-log-vectors/vectors.json: an MMR_SHA384
// log built by this repository's Go checkpoint runner and the ML-DSA-87
// CNSA 2.0 checkpoints it cut over it. Python's existing CNSA 2.0 verifier,
// which builds no such log, is the independent verifier: its test re-verifies
// each statement and rebuilds the tree from the entries.
//
// ML-DSA signatures are hedged (random), so -check does not compare signature
// bytes. It verifies the committed file with the Go verifier and re-derives
// every other field by building the log again. Run it from the go/ directory:
//
//	go run ./test/cnsa2vectors
//	go run ./test/cnsa2vectors -check
package main

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/action-state-group/checkpointed-local-log/go/checkpoint"
	"github.com/action-state-group/checkpointed-local-log/go/cll"
	"github.com/action-state-group/checkpointed-local-log/go/mmr"
	"github.com/action-state-group/checkpointed-local-log/go/store/memory"
)

const (
	target = "cnsa2-log-vectors/vectors.json"
	sums   = "cnsa2-log-vectors/SHA256SUMS"
	logID  = "cnsa2-sha384-log"
)

func sumLine(data []byte) []byte {
	return []byte(fmt.Sprintf("%x  vectors.json\n", sha256.Sum256(data)))
}

// Document is the vectors file.
type Document struct {
	Version     int          `json:"version"`
	Description string       `json:"description"`
	LogID       string       `json:"log_id"`
	Key         Key          `json:"key"`
	Entries     []string     `json:"entries"`
	Nodes       []string     `json:"nodes"`
	Checkpoints []Checkpoint `json:"checkpoints"`
}

// Key is the log's trusted ML-DSA-87 key.
type Key struct {
	Alg  int64  `json:"alg"`
	Seed string `json:"seed"`
	Pub  string `json:"pub"`
	Kid  string `json:"kid"`
}

// Checkpoint is one statement and what it commits to.
type Checkpoint struct {
	LeafCount  int    `json:"leaf_count"`
	MMRSize    uint64 `json:"mmr_size"`
	PrevSize   uint64 `json:"prev_size"`
	Commitment string `json:"commitment"`
	CoseHex    string `json:"cose_hex"`
}

func main() {
	check := flag.Bool("check", false, "verify the committed file")
	flag.Parse()
	if err := run(*check); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// entry n is the SHA-384 digest of n as 8 bytes big-endian: the entries of
// mmr-sha384-vectors/, so the first 21 leaves are that log's.
func entry(n int) []byte {
	var raw [8]byte
	binary.BigEndian.PutUint64(raw[:], uint64(n))
	digest := sha512.Sum384(raw[:])
	return digest[:]
}

func seed() []byte { return bytes.Repeat([]byte{7}, 32) }

func build() (Document, error) {
	ctx := context.Background()
	key, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), seed())
	if err != nil {
		return Document{}, err
	}
	signer, err := checkpoint.NewMLDSASigner(key, checkpoint.ProfileCNSA2)
	if err != nil {
		return Document{}, err
	}
	store, err := memory.NewWithHash(cll.HashSHA384)
	if err != nil {
		return Document{}, err
	}
	config := checkpoint.DefaultRunnerConfig(logID)
	config.Cadence.CadenceEntries = 1
	runner, err := checkpoint.NewRunner(config, store, signer)
	if err != nil {
		return Document{}, err
	}
	document := Document{
		Version:     1,
		Description: "An MMR_SHA384 log built by the Go checkpoint runner and its ML-DSA-87 CNSA 2.0 checkpoints (CLL -05). Entry n is SHA-384(n as 8 bytes big-endian): the entries of mmr-sha384-vectors/. The second checkpoint carries the consistency proof from the first.",
		LogID:       logID,
		Key:         Key{Alg: checkpoint.AlgMLDSA87, Seed: hex.EncodeToString(seed()), Pub: hex.EncodeToString(key.PublicKey().Bytes()), Kid: signer.KeyID()},
	}
	started := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	appended := 0
	for step, leaves := range []int{7, 21} {
		for ; appended < leaves; appended++ {
			value := entry(appended)
			document.Entries = append(document.Entries, hex.EncodeToString(value))
			if _, err := store.Append(ctx, cll.AppendInput{Value: value, AppendedAt: started.Add(time.Duration(appended) * time.Second)}); err != nil {
				return Document{}, err
			}
		}
		if _, err := runner.RunOnce(ctx, started.Add(time.Duration(step+1)*time.Hour)); err != nil {
			return Document{}, err
		}
		state, err := store.LoadCLL(ctx)
		if err != nil {
			return Document{}, err
		}
		record, err := checkpoint.ParseRecordWith(mmr.SHA384, state.Checkpoint.Bytes)
		if err != nil {
			return Document{}, err
		}
		var commitment []byte
		for _, peak := range record.NewPeaks {
			commitment = append(commitment, peak...)
		}
		document.Checkpoints = append(document.Checkpoints, Checkpoint{
			LeafCount: leaves, MMRSize: record.MMRSize, PrevSize: record.PrevSize,
			Commitment: hex.EncodeToString(commitment), CoseHex: hex.EncodeToString(state.Checkpoint.Bytes),
		})
		document.Nodes = nil
		for _, node := range state.Nodes {
			document.Nodes = append(document.Nodes, hex.EncodeToString(node))
		}
	}
	return document, nil
}

func run(check bool) error {
	if !check {
		document, err := build()
		if err != nil {
			return err
		}
		encoded, err := json.MarshalIndent(document, "", "  ")
		if err != nil {
			return err
		}
		encoded = append(encoded, '\n')
		if err := os.WriteFile("../"+target, encoded, 0o644); err != nil {
			return err
		}
		return os.WriteFile("../"+sums, sumLine(encoded), 0o644)
	}
	raw, err := os.ReadFile("../" + target)
	if err != nil {
		return err
	}
	if recorded, err := os.ReadFile("../" + sums); err != nil || !bytes.Equal(recorded, sumLine(raw)) {
		return fmt.Errorf("%s does not match %s", sums, target)
	}
	var committed Document
	if err := json.Unmarshal(raw, &committed); err != nil {
		return err
	}
	return verify(committed)
}

// verify checks the committed file without writing: the statements verify
// under the key, and rebuilding the log from the entries gives the same
// nodes and commitments.
func verify(committed Document) error {
	fresh, err := build()
	if err != nil {
		return err
	}
	if committed.Key != fresh.Key || committed.LogID != fresh.LogID || committed.Description != fresh.Description {
		return fmt.Errorf("key, log id or description differ from a fresh build")
	}
	if fmt.Sprint(committed.Entries) != fmt.Sprint(fresh.Entries) || fmt.Sprint(committed.Nodes) != fmt.Sprint(fresh.Nodes) {
		return fmt.Errorf("entries or nodes differ from a fresh build")
	}
	key, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), seed())
	if err != nil {
		return err
	}
	signer, err := checkpoint.NewMLDSASigner(key, checkpoint.ProfileCNSA2)
	if err != nil {
		return err
	}
	trusted, err := signer.TrustedSigner(logID)
	if err != nil {
		return err
	}
	if len(committed.Checkpoints) != len(fresh.Checkpoints) {
		return fmt.Errorf("%d checkpoints, fresh build has %d", len(committed.Checkpoints), len(fresh.Checkpoints))
	}
	for index, cp := range committed.Checkpoints {
		want := fresh.Checkpoints[index]
		if cp.LeafCount != want.LeafCount || cp.MMRSize != want.MMRSize || cp.PrevSize != want.PrevSize || cp.Commitment != want.Commitment {
			return fmt.Errorf("checkpoint %d differs from a fresh build", index)
		}
		statement, err := hex.DecodeString(cp.CoseHex)
		if err != nil {
			return err
		}
		record, err := checkpoint.ParseRecordWith(mmr.SHA384, statement)
		if err != nil {
			return fmt.Errorf("checkpoint %d: %w", index, err)
		}
		if err := record.VerifySignatureWith(trusted); err != nil {
			return fmt.Errorf("checkpoint %d: %w", index, err)
		}
		// The signed claims are the ones the fresh build commits to, so a
		// swapped statement fails here even though signatures are not compared.
		var signedCommitment []byte
		for _, peak := range record.NewPeaks {
			signedCommitment = append(signedCommitment, peak...)
		}
		if record.MMRSize != want.MMRSize || record.PrevSize != want.PrevSize || hex.EncodeToString(signedCommitment) != want.Commitment {
			return fmt.Errorf("checkpoint %d: signed size, previous size or commitment differ from a fresh build", index)
		}
	}
	return nil
}
