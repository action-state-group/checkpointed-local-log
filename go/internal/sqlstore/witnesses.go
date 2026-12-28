// SPDX-License-Identifier: Apache-2.0

package sqlstore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/action-state-group/checkpointed-local-log/go/cll"
	"github.com/action-state-group/checkpointed-local-log/go/internal/backend"
)

// PendingWitnesses returns up to limit due witnesses ordered by checkpoint size
// and witness ID.
func (d *StateDialect) PendingWitnesses(ctx context.Context, q Queryer, ref LogRef, now time.Time, limit int) ([]cll.WitnessState, error) {
	engine := backend.NewWithHash(ref.Hash)
	// The arguments are checked before the stored rows are read.
	if _, err := engine.PendingWitnesses(now, limit); err != nil {
		return nil, err
	}
	if err := d.loadPendingEngine(ctx, q, ref, "", engine); err != nil {
		return nil, err
	}
	return engine.PendingWitnesses(now, limit)
}

// PendingWitnessesFor returns up to limit due witnesses for witnessID.
func (d *StateDialect) PendingWitnessesFor(ctx context.Context, q Queryer, ref LogRef, witnessID string, now time.Time, limit int) ([]cll.WitnessState, error) {
	engine := backend.NewWithHash(ref.Hash)
	// The arguments are checked before the stored rows are read.
	if _, err := engine.PendingWitnessesFor(witnessID, now, limit); err != nil {
		return nil, err
	}
	if err := d.loadPendingEngine(ctx, q, ref, witnessID, engine); err != nil {
		return nil, err
	}
	return engine.PendingWitnessesFor(witnessID, now, limit)
}

func (d *StateDialect) loadPendingEngine(ctx context.Context, q Queryer, ref LogRef, witnessID string, engine *backend.Engine) error {
	witnesses, err := d.loadWireWitnesses(ctx, q, ref, witnessID)
	if err != nil {
		return err
	}
	state, err := backend.StateFromWire(ref.Hash, backend.WireState{Size: "0", IndexedSeq: "0", Nodes: []string{}, Witnesses: witnesses})
	if err != nil {
		return err
	}
	return engine.Replace(nil, state)
}

// GetWitness loads one witness row and checks that its index columns match the JSON.
func (d *StateDialect) GetWitness(ctx context.Context, q Queryer, ref LogRef, witnessID string, checkpointSize uint64) (cll.WitnessState, error) {
	if cll.ValidateIdentifier(witnessID) != nil || checkpointSize == 0 {
		return cll.WitnessState{}, fmt.Errorf("%w: invalid witness key", cll.ErrInvalid)
	}
	row := q.QueryRowContext(ctx, ref.SQL(d.SelectWitness), ref.ID, witnessID, strconv.FormatUint(checkpointSize, 10))
	var (
		id       string
		attempts uint32
		encoded  []byte
		err      error
	)
	switch {
	case d.ScanGetWitness != nil:
		id, attempts, encoded, err = d.ScanGetWitness(row)
	case d.CheckWitnessCase:
		err = row.Scan(&id, &attempts, &encoded)
	default:
		err = row.Scan(&attempts, &encoded)
	}
	if errors.Is(err, sql.ErrNoRows) || (err == nil && d.CheckWitnessCase && id != witnessID) {
		return cll.WitnessState{}, cll.ErrNotFound
	}
	if err != nil {
		return cll.WitnessState{}, err
	}
	result, err := backend.UnmarshalWitness(ref.Hash, encoded)
	if err == nil && (result.Attempts != attempts || result.WitnessID != witnessID || result.CheckpointSize != checkpointSize) {
		return result, fmt.Errorf("%w: witness index disagrees with JSON", cll.ErrCorrupt)
	}
	return result, err
}

// CommitWitness validates next and applies a compare-and-set witness transition
// inside the caller's write transaction.
func (d *StateDialect) CommitWitness(ctx context.Context, tx Queryer, ref LogRef, expectedAttempts uint32, next cll.WitnessState) error {
	if err := backend.ValidateWitness(ref.Hash, backend.StampWitness(next)); err != nil {
		return err
	}
	return d.CommitWitnessValidated(ctx, tx, ref, expectedAttempts, next)
}

// CommitWitnessValidated applies a pre-validated compare-and-set witness transition.
func (d *StateDialect) CommitWitnessValidated(ctx context.Context, tx Queryer, ref LogRef, expectedAttempts uint32, next cll.WitnessState) error {
	sizeText := strconv.FormatUint(next.CheckpointSize, 10)
	id, size, attempts, encodedCurrent, err := d.scanWitnessRow(
		tx.QueryRowContext(ctx, ref.SQL(d.SelectWitnessForCommit), ref.ID, next.WitnessID, sizeText),
	)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && d.CheckWitnessCase && id != next.WitnessID) {
		return fmt.Errorf("%w: witness state changed", cll.ErrContention)
	}
	if err != nil {
		return err
	}
	current, err := backend.UnmarshalWitness(ref.Hash, encodedCurrent)
	if err != nil {
		return err
	}
	if current.Attempts != attempts || current.WitnessID != id || strconv.FormatUint(current.CheckpointSize, 10) != size {
		return fmt.Errorf("%w: witness index disagrees with JSON", cll.ErrCorrupt)
	}
	updated, err := backend.ApplyWitness(cll.State{Hash: ref.Hash, Witnesses: []cll.WitnessState{current}}, expectedAttempts, next)
	if err != nil {
		return err
	}
	encoded, err := backend.MarshalWitness(updated.Witnesses[0])
	if err != nil {
		return err
	}
	result, err := tx.ExecContext(ctx, ref.SQL(d.UpdateWitness), next.Attempts, encoded, ref.ID, next.WitnessID, sizeText, expectedAttempts)
	if err != nil {
		return err
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if changed != 1 {
		return fmt.Errorf("%w: witness CAS failed", cll.ErrContention)
	}
	return nil
}
