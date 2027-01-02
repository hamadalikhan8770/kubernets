package runner

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/hamadalikhan8770/kubernets/services/collector/contract"
	"github.com/hamadalikhan8770/kubernets/services/collector/internal/delivery"
)

func TestRunRetriesSameCollectionWithBoundedBackoff(t *testing.T) {
	snapshot := testSnapshot(t)
	submitter := &fakeSubmitter{
		errors: []error{
			&delivery.DeliveryError{Retryable: true},
			&delivery.DeliveryError{Retryable: true},
			&delivery.DeliveryError{Retryable: true},
			nil,
		},
	}
	config := testConfig()
	config.BaseDelay = 100 * time.Millisecond
	config.MaxDelay = 200 * time.Millisecond
	collector := fakeCollector{snapshot: snapshot}
	r, err := New(collector, submitter, config, nil)
	if err != nil {
		t.Fatal(err)
	}

	var delays []time.Duration
	ctx, cancel := context.WithCancel(context.Background())
	r.wait = func(_ context.Context, duration time.Duration) error {
		if duration == config.Interval {
			cancel()
			return context.Canceled
		}
		delays = append(delays, duration)
		return nil
	}
	if err := r.Run(ctx); err != nil {
		t.Fatalf("Run() error = %v", err)
	}
	if !reflect.DeepEqual(delays, []time.Duration{
		100 * time.Millisecond, 200 * time.Millisecond, 200 * time.Millisecond,
	}) {
		t.Fatalf("retry delays = %v", delays)
	}
	if len(submitter.snapshots) != 4 {
		t.Fatalf("submit attempts = %d, want 4", len(submitter.snapshots))
	}
	for _, attempt := range submitter.snapshots {
		if attempt.CollectionID != snapshot.CollectionID {
			t.Fatalf("retry collection id = %q, want %q", attempt.CollectionID, snapshot.CollectionID)
		}
	}
}

func TestRunDoesNotRetryPermanentDeliveryFailure(t *testing.T) {
	submitter := &fakeSubmitter{
		errors: []error{&delivery.DeliveryError{StatusCode: 401, Retryable: false}},
	}
	r, err := New(fakeCollector{snapshot: testSnapshot(t)}, submitter, testConfig(), nil)
	if err != nil {
		t.Fatal(err)
	}
	var logs []string
	r.log = func(message string) { logs = append(logs, message) }
	ctx, cancel := context.WithCancel(context.Background())
	r.wait = func(_ context.Context, _ time.Duration) error {
		cancel()
		return context.Canceled
	}
	if err := r.Run(ctx); err != nil {
		t.Fatalf("Run() error = %v", err)
	}
	if len(submitter.snapshots) != 1 {
		t.Fatalf("submit attempts = %d, want 1", len(submitter.snapshots))
	}
	if !reflect.DeepEqual(logs, []string{"collector collection started", "collector snapshot delivery failed: snapshot API returned HTTP 401"}) {
		t.Fatalf("logs = %v", logs)
	}
}

func TestRunStopsRetryWhenContextIsCancelled(t *testing.T) {
	submitter := &fakeSubmitter{errors: []error{&delivery.DeliveryError{Retryable: true}}}
	r, err := New(fakeCollector{snapshot: testSnapshot(t)}, submitter, testConfig(), nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	r.wait = func(context.Context, time.Duration) error {
		cancel()
		return context.Canceled
	}
	if err := r.Run(ctx); err != nil {
		t.Fatalf("Run() error = %v", err)
	}
	if len(submitter.snapshots) != 1 {
		t.Fatalf("submit attempts after cancellation = %d, want 1", len(submitter.snapshots))
	}
}

func TestNewRejectsUnboundedRetryConfiguration(t *testing.T) {
	config := testConfig()
	config.MaxAttempts = 9
	if _, err := New(fakeCollector{}, &fakeSubmitter{}, config, nil); err == nil {
		t.Fatal("runner accepted more than eight attempts")
	}
}

type fakeCollector struct {
	snapshot contract.Snapshot
	err      error
}

func (c fakeCollector) Collect(context.Context, string) (contract.Snapshot, error) {
	return c.snapshot, c.err
}

type fakeSubmitter struct {
	errors    []error
	snapshots []contract.Snapshot
}

func (s *fakeSubmitter) Submit(_ context.Context, snapshot contract.Snapshot) error {
	s.snapshots = append(s.snapshots, snapshot)
	if len(s.snapshots) <= len(s.errors) {
		return s.errors[len(s.snapshots)-1]
	}
	return errors.New("unexpected submit attempt")
}

func testConfig() Config {
	return Config{
		Version:         "test",
		Interval:        time.Hour,
		CollectionLimit: time.Minute,
		MaxAttempts:     5,
		BaseDelay:       time.Millisecond,
		MaxDelay:        10 * time.Millisecond,
	}
}

func testSnapshot(t *testing.T) contract.Snapshot {
	t.Helper()
	id, err := contract.NewCollectionID()
	if err != nil {
		t.Fatal(err)
	}
	return contract.Snapshot{
		SchemaVersion:    contract.SchemaVersion,
		CollectionID:     id,
		CollectedAt:      time.Now().UTC(),
		CollectorVersion: "test",
		Nodes:            []contract.Node{},
		Pods:             []contract.Pod{},
		Deployments:      []contract.Deployment{},
		Events:           []contract.Event{},
	}
}
