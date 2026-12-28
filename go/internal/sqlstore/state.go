// SPDX-License-Identifier: Apache-2.0

package sqlstore

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"

	"github.com/action-state-group/checkpointed-local-log/go/cll"
	"github.com/action-state-group/checkpointed-local-log/go/internal/backend"
)

// StateDialect supplies the SQL queries and dialect hooks for CLL state and witness operations.
type StateDialect struct {
	SelectMeta             string
	SelectMetaForUpdate    string
	SelectNodes            string
	SelectWitnesses        string
	SelectWitnessesFor     string
	SelectWitness          string
	SelectWitnessForCommit string
	SelectFirstEntry       string
	UpdateMeta             string
	InsertNode             string
	InsertWitness          string
	UpdateWitness          string
	// CheckWitnessCase skips witness rows whose stored witness_id differs only by case.
	CheckWitnessCase bool
	// DecodeMeta decodes cll_meta.state into WireState; nil uses backend.UnmarshalMetadata.
	DecodeMeta func([]byte) (backend.WireState, error)
	// MarshalNewerLeaf encodes a SHA-256 mmr-profile-01 state; nil uses backend.MarshalGuardedMetadata.
	MarshalNewerLeaf func(context.Context, Queryer, cll.State) ([]byte, error)
	// ScanWitnessRows and ScanWitnessRow decode (witness_id, checkpoint_size, attempts, witness)
	// from concrete *sql.Rows / *sql.Row; nil uses standard types.
	ScanWitnessRows func(*sql.Rows) (string, string, uint32, []byte, error)
	ScanWitnessRow  func(*sql.Row) (string, string, uint32, []byte, error)
	// ScanGetWitness decodes GetWitness's row into (witness_id, attempts, witness); nil scans standard types.
	ScanGetWitness func(*sql.Row) (string, uint32, []byte, error)
}

func (d *StateDialect) scanWitnessRows(rows *sql.Rows) (string, string, uint32, []byte, error) {
	if d.ScanWitnessRows != nil {
		return d.ScanWitnessRows(rows)
	}
	var id, size string
	var attempts uint32
	var encoded []byte
	err := rows.Scan(&id, &size, &attempts, &encoded)
	return id, size, attempts, encoded, err
}

func (d *StateDialect) scanWitnessRow(row *sql.Row) (string, string, uint32, []byte, error) {
	if d.ScanWitnessRow != nil {
		return d.ScanWitnessRow(row)
	}
	var id, size string
	var attempts uint32
	var encoded []byte
	err := row.Scan(&id, &size, &attempts, &encoded)
	return id, size, attempts, encoded, err
}

// LoadState loads metadata, dense MMR nodes, and witness rows for ref.
func (d *StateDialect) LoadState(ctx context.Context, q Queryer, ref LogRef, forUpdate bool) (cll.State, error) {
	rawQuery := d.SelectMeta
	if forUpdate && d.SelectMetaForUpdate != "" {
		rawQuery = d.SelectMetaForUpdate
	}
	var raw []byte
	if err := q.QueryRowContext(ctx, ref.SQL(rawQuery), ref.ID).Scan(&raw); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return cll.State{}, fmt.Errorf("%w: missing CLL metadata", cll.ErrCorrupt)
		}
		return cll.State{}, err
	}
	var (
		wire backend.WireState
		err  error
	)
	if d.DecodeMeta != nil {
		wire, err = d.DecodeMeta(raw)
	} else {
		wire, err = backend.UnmarshalMetadata(raw)
	}
	if err != nil {
		return cll.State{}, err
	}
	wire.Nodes = []string{}
	rows, err := q.QueryContext(ctx, ref.SQL(d.SelectNodes), ref.ID)
	if err != nil {
		return cll.State{}, err
	}
	position := uint64(0)
	for rows.Next() {
		var stored uint64
		var node []byte
		if err := rows.Scan(&stored, &node); err != nil {
			return cll.State{}, closeRows(rows, err)
		}
		if stored != position {
			return cll.State{}, closeRows(rows, fmt.Errorf("%w: stored node positions are not dense", cll.ErrCorrupt))
		}
		wire.Nodes = append(wire.Nodes, base64.StdEncoding.EncodeToString(node))
		position++
	}
	if err := rows.Err(); err != nil {
		return cll.State{}, closeRows(rows, err)
	}
	if err := rows.Close(); err != nil {
		return cll.State{}, err
	}
	wire.Witnesses, err = d.loadWireWitnesses(ctx, q, ref, "")
	if err != nil {
		return cll.State{}, err
	}
	return backend.StateFromWire(ref.Hash, wire)
}

// loadWireWitnesses reads the log's witness rows, or only witnessID's when
// witnessID is not empty (the primary key serves that prefix).
func (d *StateDialect) loadWireWitnesses(ctx context.Context, q Queryer, ref LogRef, witnessID string) ([]backend.WireWitness, error) {
	var (
		rows *sql.Rows
		err  error
	)
	if witnessID == "" {
		rows, err = q.QueryContext(ctx, ref.SQL(d.SelectWitnesses), ref.ID)
	} else {
		rows, err = q.QueryContext(ctx, ref.SQL(d.SelectWitnessesFor), ref.ID, witnessID)
	}
	if err != nil {
		return nil, err
	}
	witnesses := []backend.WireWitness{}
	for rows.Next() {
		id, size, attempts, encoded, err := d.scanWitnessRows(rows)
		if err != nil {
			return nil, closeRows(rows, err)
		}
		if d.CheckWitnessCase && witnessID != "" && id != witnessID {
			continue
		}
		var witness backend.WireWitness
		if err := json.Unmarshal(encoded, &witness); err != nil {
			return nil, closeRows(rows, fmt.Errorf("%w: decode witness row: %v", cll.ErrCorrupt, err))
		}
		if witness.WitnessID != id || witness.CheckpointSize != size || witness.Attempts != attempts {
			return nil, closeRows(rows, fmt.Errorf("%w: witness index disagrees with JSON", cll.ErrCorrupt))
		}
		witnesses = append(witnesses, witness)
	}
	if err := rows.Err(); err != nil {
		return nil, closeRows(rows, err)
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	return witnesses, nil
}

func (d *StateDialect) stateMetadata(ctx context.Context, q Queryer, ref LogRef, state cll.State) ([]byte, error) {
	if ref.Hash.Normalize() != cll.HashSHA256 || len(state.Nodes) == 0 {
		return backend.MarshalMetadata(state)
	}
	var first []byte
	if err := q.QueryRowContext(ctx, ref.SQL(d.SelectFirstEntry), ref.ID).Scan(&first); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	if !backend.InNewerLeafFormat(state.Nodes, first) {
		return backend.MarshalMetadata(state)
	}
	if d.MarshalNewerLeaf != nil {
		return d.MarshalNewerLeaf(ctx, q, state)
	}
	return backend.MarshalGuardedMetadata(state)
}

// CommitState applies a CommitCLL transition inside the caller's write transaction.
func (d *StateDialect) CommitState(ctx context.Context, tx Queryer, ref LogRef, expectedSize uint64, expectedCheckpoint []byte, next cll.State) error {
	current, err := d.LoadState(ctx, tx, ref, d.SelectMetaForUpdate != "")
	if err != nil {
		return err
	}
	updated, err := backend.ApplyCLL(current, expectedSize, expectedCheckpoint, next)
	if err != nil {
		return err
	}
	metadata, err := d.stateMetadata(ctx, tx, ref, updated)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, ref.SQL(d.UpdateMeta), metadata, ref.ID); err != nil {
		return err
	}
	for position := len(current.Nodes); position < len(updated.Nodes); position++ {
		if _, err := tx.ExecContext(ctx, ref.SQL(d.InsertNode), ref.ID, position, updated.Nodes[position]); err != nil {
			return err
		}
	}
	if len(updated.Witnesses) == 0 {
		return nil
	}
	existing := make(map[string]struct{}, len(current.Witnesses))
	for _, witness := range current.Witnesses {
		existing[backend.WitnessKey(witness.WitnessID, witness.CheckpointSize)] = struct{}{}
	}
	for _, witness := range updated.Witnesses {
		if _, found := existing[backend.WitnessKey(witness.WitnessID, witness.CheckpointSize)]; found {
			continue
		}
		encoded, err := backend.MarshalWitness(witness)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, ref.SQL(d.InsertWitness), ref.ID, witness.WitnessID, strconv.FormatUint(witness.CheckpointSize, 10), witness.Attempts, encoded); err != nil {
			return err
		}
	}
	return nil
}
