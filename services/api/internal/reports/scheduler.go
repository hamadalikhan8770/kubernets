package reports

import (
	"context"
	"database/sql"
	"fmt"
	"log"
	"time"

	"github.com/hamadalikhan8770/kubernets/services/api/internal/auth"
	"github.com/hamadalikhan8770/kubernets/services/api/internal/tenanttx"
)

// SchedulerInterval is the poll cadence for due schedules.
const SchedulerInterval = time.Minute

// claimsFor builds server-side verified claims from the stored
// schedule creator row. The creator's subject/role were recorded
// when the schedule was created by an authenticated request;
// the poller never accepts client input.
func claimsFor(due DueSchedule) *auth.Claims {
	return &auth.Claims{
		Subject:    due.CreatorSubject,
		ProviderID: due.ProviderID,
		CustomerID: due.CustomerID,
		Role:       due.CreatorRole,
	}
}

// RunDueOnce generates reports for every due schedule exactly
// once per scheduled instant. The idempotency key
// (schedule:<id>:<scheduled_for>) makes replays return the
// existing revision, and next_run_at advances by one interval
// from the scheduled instant (no drift; bounded catch-up of one
// period per poll). Failures leave the schedule due for the
// next poll — generation is recoverable, never duplicated.
func (s *Service) RunDueOnce(ctx context.Context) error {
	due, err := s.ListDueSchedules()
	if err != nil {
		return err
	}
	for _, d := range due {
		if err := s.RunDueSchedule(ctx, d); err != nil {
			log.Printf("reports scheduler: schedule %s failed: %v", d.ScheduleID, err)
		}
	}
	return nil
}

// RunDueSchedule executes one due schedule inside its tenant
// transaction. Exported for integration tests.
func (s *Service) RunDueSchedule(ctx context.Context, due DueSchedule) error {
	claims := claimsFor(due)
	idemKey := fmt.Sprintf("schedule:%s:%s", due.ScheduleID,
		due.NextRunAt.UTC().Format(time.RFC3339))
	nextRun := due.NextRunAt.Add(time.Duration(due.IntervalHours) * time.Hour)

	return tenanttx.WithTx(ctx, s.db, claims, func(tx *sql.Tx) error {
		scope, err := ClusterScope(tx, due.ClusterID)
		if err != nil {
			return err
		}
		actor, err := ActorFor(tx, due.ProviderID, due.CreatorSubject)
		if err != nil {
			return err
		}
		report, replayed, err := s.GenerateInTx(tx, scope, actor,
			GenerateInput{Title: "Scheduled report", IdempotencyKey: idemKey},
			s.now())
		if err != nil {
			return err
		}
		if !replayed {
			if err := WriteAudit(tx, scope, actor, "report.generated",
				"report", report.ID, map[string]any{
					"cluster_id":  scope.ClusterID,
					"scheduled":   true,
					"schedule_id": due.ScheduleID,
				}); err != nil {
				return err
			}
			if err := EnqueueOutbox(tx, scope, "report.generated", "report",
				report.ID, "report.generated:"+report.ID, map[string]any{
					"report_id":   report.ID,
					"cluster_id":  scope.ClusterID,
					"schedule_id": due.ScheduleID,
				}); err != nil {
				return err
			}
		}
		_, err = tx.ExecContext(ctx,
			`UPDATE report_schedules
			    SET next_run_at = $1, last_report_id = $2
			  WHERE id = $3 AND cluster_id = $4 AND enabled
			    AND next_run_at = $5`,
			nextRun, report.ID, due.ScheduleID, due.ClusterID, due.NextRunAt)
		if err != nil {
			return fmt.Errorf("advance schedule: %w", err)
		}
		return nil
	})
}

// StartScheduler runs the poll loop until ctx is cancelled. It
// is only wired in main.go when REPORT_SCHEDULER_ENABLED=true;
// the default deployment never schedules.
func StartScheduler(ctx context.Context, svc *Service) {
	ticker := time.NewTicker(SchedulerInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := svc.RunDueOnce(ctx); err != nil {
				log.Printf("reports scheduler: poll failed: %v", err)
			}
		}
	}
}
