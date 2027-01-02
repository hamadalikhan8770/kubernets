package runner

import (
	"context"
	"errors"
	"time"

	"github.com/hamadalikhan8770/kubernets/services/collector/contract"
	"github.com/hamadalikhan8770/kubernets/services/collector/internal/delivery"
)

type Collector interface {
	Collect(context.Context, string) (contract.Snapshot, error)
}

type Submitter interface {
	Submit(context.Context, contract.Snapshot) error
}

type Config struct {
	Version         string
	Interval        time.Duration
	CollectionLimit time.Duration
	MaxAttempts     int
	BaseDelay       time.Duration
	MaxDelay        time.Duration
}

type Runner struct {
	collector Collector
	submitter Submitter
	config    Config
	log       func(string)
	wait      func(context.Context, time.Duration) error
}

func New(collector Collector, submitter Submitter, config Config, logger func(string)) (*Runner, error) {
	if collector == nil || submitter == nil {
		return nil, errors.New("collector and submitter are required")
	}
	if config.Version == "" || config.Interval <= 0 || config.CollectionLimit <= 0 ||
		config.MaxAttempts < 1 || config.MaxAttempts > 8 ||
		config.BaseDelay <= 0 || config.MaxDelay < config.BaseDelay {
		return nil, errors.New("invalid collector runner configuration")
	}
	if logger == nil {
		logger = func(string) {}
	}
	return &Runner{
		collector: collector,
		submitter: submitter,
		config:    config,
		log:       logger,
		wait:      waitContext,
	}, nil
}

func (r *Runner) Run(ctx context.Context) error {
	for {
		if err := ctx.Err(); err != nil {
			return nil
		}
		r.runOnce(ctx)
		if err := r.wait(ctx, r.config.Interval); err != nil {
			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				return nil
			}
			return err
		}
	}
}

func (r *Runner) runOnce(ctx context.Context) {
	if ctx.Err() != nil {
		return
	}

	r.log("collector collection started")

	collectionCtx, cancel := context.WithTimeout(ctx, r.config.CollectionLimit)
	snapshot, err := r.collector.Collect(collectionCtx, r.config.Version)
	cancel()

	if err != nil {
		if ctx.Err() == nil {
			r.log("collector collection failed: " + err.Error())
		}
		return
	}

	if err := r.deliver(ctx, snapshot); err != nil {
		if ctx.Err() == nil {
			r.log("collector snapshot delivery failed: " + err.Error())
		}
		return
	}

	if ctx.Err() == nil {
		r.log("collector snapshot delivered")
	}
}

func (r *Runner) deliver(ctx context.Context, snapshot contract.Snapshot) error {
	delay := r.config.BaseDelay
	var lastErr error
	for attempt := 0; attempt < r.config.MaxAttempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		lastErr = r.submitter.Submit(ctx, snapshot)
		if lastErr == nil {
			return nil
		}
		var deliveryErr *delivery.DeliveryError
		if !errors.As(lastErr, &deliveryErr) || !deliveryErr.Retryable ||
			attempt+1 == r.config.MaxAttempts {
			return lastErr
		}
		if err := r.wait(ctx, delay); err != nil {
			return err
		}
		if delay > r.config.MaxDelay/2 {
			delay = r.config.MaxDelay
		} else {
			delay *= 2
		}
	}
	return lastErr
}

func waitContext(ctx context.Context, duration time.Duration) error {
	timer := time.NewTimer(duration)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
