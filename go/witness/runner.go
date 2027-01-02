package witness

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"sync"
	"time"

	"github.com/action-state-group/checkpointed-local-log/go/checkpoint"
	"github.com/action-state-group/checkpointed-local-log/go/cll"
	"github.com/action-state-group/checkpointed-local-log/go/internal/portable"
)

// Submitter sends a signed checkpoint to one witness.
type Submitter interface {
	Submit(context.Context, []byte) (Receipt, error)
}

// Verifier validates a receipt without trusting the submitting server.
type Verifier interface {
	Verify([]byte, Receipt) error
}

// DeliveryConfig controls the host-owned retry loop.
type DeliveryConfig struct {
	PollInterval time.Duration
	BaseBackoff  time.Duration
	MaxBackoff   time.Duration
	Jitter       bool
	// TrustedSigners are the keys the caller trusts for the checkpoints it
	// delivers, one per key a log has signed with that is still queued; they
	// verify ML-DSA checkpoints before submission (see Client.WithTrustedSigners).
	// Nil means no list; an empty, non-nil slice trusts nothing.
	TrustedSigners []checkpoint.TrustedSigner
}

// DefaultDeliveryConfig returns bounded exponential retry defaults.
func DefaultDeliveryConfig() DeliveryConfig {
	return DeliveryConfig{PollInterval: time.Minute, BaseBackoff: time.Second, MaxBackoff: time.Hour, Jitter: true}
}

// DeliveryRunner delivers pending checkpoints independently per witness. Its
// store holds one log's queue: the runner takes the (issuer, log ID) of the
// first checkpoint that verifies, and a checkpoint of another log stays
// retryable and is not sent.
type DeliveryRunner struct {
	config    DeliveryConfig
	store     cll.WitnessStateStore
	clients   map[string]Submitter
	verifiers map[string]Verifier
	notify    chan struct{}
	mu        sync.Mutex
	// The (issuer, log ID) of the queue: that of the first checkpoint that
	// verified. A queue holds one log.
	logMu sync.Mutex
	log   *[2]string
}

// sameLog reports whether record is of the log this runner's queue holds.
func (r *DeliveryRunner) sameLog(record checkpoint.Record) bool {
	r.logMu.Lock()
	defer r.logMu.Unlock()
	log := [2]string{record.Issuer, record.LogID}
	if r.log == nil {
		r.log = &log
	}
	return *r.log == log
}

// NewDeliveryRunner validates dependencies without starting background work.
func NewDeliveryRunner(config DeliveryConfig, store cll.WitnessStateStore, clients map[string]Submitter, verifiers map[string]Verifier) (*DeliveryRunner, error) {
	if config.PollInterval <= 0 || config.BaseBackoff <= 0 || config.MaxBackoff < config.BaseBackoff || store == nil || len(clients) == 0 || len(clients) > cll.MaxWitnesses || len(verifiers) != len(clients) {
		return nil, fmt.Errorf("%w: invalid witness delivery configuration", cll.ErrInvalid)
	}
	config.TrustedSigners = slices.Clone(config.TrustedSigners)
	for _, signer := range config.TrustedSigners {
		if _, err := signer.KeyID(); err != nil {
			return nil, fmt.Errorf("%w: invalid trusted signer", cll.ErrInvalid)
		}
	}
	clientCopy := make(map[string]Submitter, len(clients))
	verifierCopy := make(map[string]Verifier, len(verifiers))
	for id, client := range clients {
		verifier := verifiers[id]
		if cll.ValidateIdentifier(id) != nil || client == nil || verifier == nil {
			return nil, fmt.Errorf("%w: invalid witness dependency for %q", cll.ErrInvalid, id)
		}
		clientCopy[id], verifierCopy[id] = client, verifier
	}
	return &DeliveryRunner{config: config, store: store, clients: clientCopy, verifiers: verifierCopy, notify: make(chan struct{}, 1)}, nil
}

// Notify wakes a running delivery loop without blocking the caller.
func (r *DeliveryRunner) Notify() {
	select {
	case r.notify <- struct{}{}:
	default:
	}
}

// Run delivers until the host cancels the context.
func (r *DeliveryRunner) Run(ctx context.Context) error {
	ticker := time.NewTicker(r.config.PollInterval)
	defer ticker.Stop()
	for {
		if _, err := r.RunOnce(ctx, time.Now().UTC(), cll.MaxWitnesses); err != nil && !errors.Is(err, cll.ErrContention) {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-r.notify:
		case <-ticker.C:
		}
	}
}

// RunOnce processes due rows concurrently across witnesses and sequentially
// within each witness, at most limit rows per witness. A retryable failure
// stops that witness's current pass. A row is released to a witness only when
// the witness's row for the checkpoint's prev_size has a receipt (or there is
// no such row, and the witness's own answer decides); until then the witness's
// pass stops, so a held row never starves the other witnesses.
func (r *DeliveryRunner) RunOnce(ctx context.Context, now time.Time, limit int) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	now = portable.NormalizeTime(now)
	groups := make(map[string][]cll.WitnessState, len(r.clients))
	for id := range r.clients {
		items, err := r.store.PendingWitnessesFor(ctx, id, now, limit)
		if err != nil {
			return 0, err
		}
		if len(items) > 0 {
			groups[id] = items
		}
	}
	type outcome struct {
		completed int
		err       error
	}
	results := make(chan outcome, len(groups))
	var wait sync.WaitGroup
	for id, items := range groups {
		id, items := id, items
		wait.Add(1)
		go func() {
			defer wait.Done()
			completed := 0
			for _, item := range items {
				success, retryable, err := r.deliver(ctx, now, id, item)
				if err != nil {
					results <- outcome{completed: completed, err: err}
					return
				}
				if success {
					completed++
				}
				if retryable {
					break
				}
			}
			results <- outcome{completed: completed}
		}()
	}
	wait.Wait()
	close(results)
	completed := 0
	for result := range results {
		completed += result.completed
		if result.err != nil {
			return completed, result.err
		}
	}
	return completed, nil
}

// deliver reports whether the row received a receipt and whether the
// witness's pass must stop: after a retryable failure, or while the row's
// predecessor on this witness has no receipt.
func (r *DeliveryRunner) deliver(ctx context.Context, now time.Time, id string, item cll.WitnessState) (bool, bool, error) {
	client, clientOK := r.clients[id]
	verifier, verifierOK := r.verifiers[id]
	if !clientOK || !verifierOK {
		return false, false, fmt.Errorf("%w: no configured client and verifier for witness %q", cll.ErrInvalid, id)
	}
	record, err := checkpoint.ParseRecord(item.Checkpoint)
	if err != nil {
		next := failedWitness(item, now, true, "stored checkpoint failed verification", r.backoff(item.Attempts))
		return false, false, r.store.CommitWitness(ctx, item.Attempts, next)
	}
	if err := verifyCheckpointSignature(item.Checkpoint, record, r.config.TrustedSigners); err != nil {
		// A key the host has not configured is the host's to fix, so the row
		// stays retryable; any other failure is a bad signature.
		untrusted := errors.Is(err, ErrSignerNotTrusted)
		next := failedWitness(item, now, !untrusted, "stored checkpoint failed verification: "+err.Error(), r.backoff(item.Attempts))
		return false, untrusted, r.store.CommitWitness(ctx, item.Attempts, next)
	}
	if !r.sameLog(record) {
		// Retryable: the row is left for the host to move, and nothing is lost
		// if the runner took the wrong log as its own.
		next := failedWitness(item, now, false, "stored checkpoint is of another log than this runner's queue", r.backoff(item.Attempts))
		return false, false, r.store.CommitWitness(ctx, item.Attempts, next)
	}
	if record.PrevSize > 0 {
		predecessor, err := r.store.GetWitness(ctx, id, record.PrevSize)
		if err == nil && predecessor.Receipt == nil {
			return false, true, nil
		}
		if err != nil && !errors.Is(err, cll.ErrNotFound) {
			return false, false, err
		}
	}
	receipt, err := client.Submit(ctx, item.Checkpoint)
	if ctxErr := ctx.Err(); ctxErr != nil {
		return false, false, ctxErr
	}
	if err != nil {
		// A client without the trusted signer is the host's configuration to
		// fix, so the row stays retryable like any other transient failure.
		retryable := IsRetryable(err) || errors.Is(err, ErrSignerNotTrusted)
		next := failedWitness(item, now, !retryable, err.Error(), r.backoff(item.Attempts))
		return false, retryable, r.store.CommitWitness(ctx, item.Attempts, next)
	}
	err = verifier.Verify(item.Checkpoint, receipt)
	var names []string
	if err == nil {
		names, err = countableNames(item.Marks.Names, verifier, item.Checkpoint, receipt)
	}
	if err != nil {
		untrusted := errors.Is(err, ErrSignerNotTrusted)
		next := failedWitness(item, now, !untrusted, err.Error(), r.backoff(item.Attempts))
		return false, untrusted, r.store.CommitWitness(ctx, item.Attempts, next)
	}
	leafIndex, treeSize := receipt.LeafIndex, receipt.TreeSize
	next := item
	next.Attempts++
	next.NextAttemptAt = now
	// The scheme is an unsigned hint: one the store does not know is dropped.
	scheme := receipt.EntryHashScheme
	if scheme != EntryHashSchemeCheckpointDigest {
		scheme = ""
	}
	next.Receipt = &cll.WitnessReceiptState{Bytes: append([]byte(nil), receipt.Bytes...), EntryHash: receipt.EntryHash, EntryHashScheme: scheme, LeafIndex: &leafIndex, TreeSize: &treeSize}
	next.Permanent = false
	next.LastError = ""
	next.Marks.Names = names
	return true, false, r.store.CommitWitness(ctx, item.Attempts, next)
}

// notCountableMark is the runner's own mark name: the stored Receipt asserts
// no continuity, so it counts as zero (capsule-anchor#211).
const notCountableMark = "not-countable"

// countableNames is names as a row with this Receipt carries them: a caller's
// notCountableMark is dropped, and the runner's own is added when verifier can
// read the Receipt's continuity and it asserts none. A verifier that cannot
// read it adds nothing, so the mark's absence says nothing.
func countableNames(names []string, verifier Verifier, statement []byte, receipt Receipt) ([]string, error) {
	kept := slices.DeleteFunc(slices.Clone(names), func(name string) bool { return name == notCountableMark })
	reader, ok := verifier.(interface {
		Continuity([]byte, Receipt) (Continuity, error)
	})
	if !ok {
		return kept, nil
	}
	continuity, err := reader.Continuity(statement, receipt)
	if err != nil || continuity != ContinuityNotAsserted {
		return kept, err
	}
	// A full list gives up its last name: a row cannot hold one more.
	if len(kept) >= cll.MaxMarkNames {
		kept = kept[:cll.MaxMarkNames-1]
	}
	return append(kept, notCountableMark), nil
}

func failedWitness(item cll.WitnessState, now time.Time, permanent bool, reason string, delay time.Duration) cll.WitnessState {
	item.Attempts++
	item.Permanent = permanent
	item.LastError = boundedText(reason)
	item.NextAttemptAt = now.Add(delay)
	return item
}

func (r *DeliveryRunner) backoff(attempts uint32) time.Duration {
	delay := r.config.BaseBackoff
	for count := uint32(0); count < attempts && delay < r.config.MaxBackoff; count++ {
		if delay > r.config.MaxBackoff-delay {
			delay = r.config.MaxBackoff
		} else {
			delay *= 2
		}
	}
	if r.config.Jitter && delay > 0 {
		delay = time.Duration(rand.Int64N(int64(delay)))
	}
	return delay
}
