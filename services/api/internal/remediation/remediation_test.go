package remediation

import (
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestTransitionMapComplete(t *testing.T) {
	legal := map[string][]string{
		StatusOpen:         {StatusAcknowledged, StatusInProgress, StatusDismissed},
		StatusAcknowledged: {StatusInProgress, StatusBlocked, StatusDismissed},
		StatusInProgress:   {StatusBlocked, StatusResolved},
		StatusBlocked:      {StatusInProgress, StatusDismissed},
		StatusResolved:     {StatusOpen},
		StatusDismissed:    {},
	}
	statuses := []string{StatusOpen, StatusAcknowledged, StatusInProgress,
		StatusBlocked, StatusResolved, StatusDismissed}
	for _, from := range statuses {
		for _, to := range statuses {
			want := false
			for _, l := range legal[from] {
				if l == to {
					want = true
				}
			}
			if got := CanTransition(from, to); got != want {
				t.Errorf("CanTransition(%s -> %s) = %v, want %v", from, to, got, want)
			}
		}
	}
	// Unknown states never transition.
	if CanTransition("bogus", StatusOpen) || CanTransition(StatusOpen, "bogus") {
		t.Fatal("unknown status must not transition")
	}
	if ValidStatus("bogus") {
		t.Fatal("bogus status reported valid")
	}
}

func TestValidateCreate(t *testing.T) {
	base := CreateInput{Title: "Fix it", Description: "d", Priority: "high"}
	if err := ValidateCreate(&base); err != nil {
		t.Fatalf("manual item rejected: %v", err)
	}
	if base.SourceType != SourceManual {
		t.Fatalf("empty source_type not normalized to manual: %q", base.SourceType)
	}

	fromFinding := CreateInput{Title: "t", Description: "d", Priority: "low",
		SourceType: SourceSecurityFinding, SourceID: "11111111-1111-1111-1111-111111111111"}
	if err := ValidateCreate(&fromFinding); err != nil {
		t.Fatalf("finding-linked item rejected: %v", err)
	}

	cases := []CreateInput{
		{Title: "", Description: "d", Priority: "low"},
		{Title: strings.Repeat("x", MaxTitleLength+1), Description: "d", Priority: "low"},
		{Title: "t", Description: "d", Priority: "urgent"},
		{Title: "t", Description: "d", Priority: "low", SourceType: "bogus"},
		{Title: "t", Description: "d", Priority: "low", SourceType: SourceDriftFinding}, // missing source_id
		{Title: "t", Description: "d", Priority: "low", SourceType: SourceManual, SourceID: "11111111-1111-1111-1111-111111111111"},
	}
	for i, tc := range cases {
		if err := ValidateCreate(&tc); err == nil {
			t.Errorf("case %d accepted invalid input %+v", i, tc)
		}
	}
}

func TestValidateComment(t *testing.T) {
	if _, err := ValidateComment("   "); err == nil {
		t.Fatal("blank comment accepted")
	}
	if _, err := ValidateComment(strings.Repeat("x", MaxCommentLength+1)); err == nil {
		t.Fatal("overlong comment accepted")
	}
	got, err := ValidateComment("  note  ")
	if err != nil || got != "note" {
		t.Fatalf("comment trim failed: %q %v", got, err)
	}
}

func TestParseFiltersStrict(t *testing.T) {
	now := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	good, err := parseFilters(url.Values{
		"status":     {"blocked"},
		"overdue":    {"true"},
		"limit":      {"10"},
		"due_before": {"2027-01-01T00:00:00Z"},
	}, now)
	if err != nil {
		t.Fatalf("valid filters rejected: %v", err)
	}
	if good.Status != StatusBlocked || !good.Overdue || good.Limit != 10 || good.DueBefore == nil {
		t.Fatalf("filters not parsed: %+v", good)
	}
	bad := []url.Values{
		{"bogus_param": {"x"}},
		{"status": {"nope"}},
		{"priority": {"nope"}},
		{"limit": {"0"}},
		{"limit": {"201"}},
		{"limit": {"abc"}},
		{"overdue": {"maybe"}},
		{"due_before": {"2027-13-01T00:00:00Z"}},
		{"assignee_user_id": {"not-a-uuid"}},
	}
	for i, q := range bad {
		if _, err := parseFilters(q, now); err == nil {
			t.Errorf("case %d (%v) accepted", i, q)
		}
	}
	// unassigned literal is allowed.
	if _, err := parseFilters(url.Values{"assignee_user_id": {"unassigned"}}, now); err != nil {
		t.Fatalf("unassigned filter rejected: %v", err)
	}
}
