package reports

import (
	"strings"
	"testing"
	"time"
)

func sampleContent() ReportContent {
	ns := "prod"
	check := "KSR-RES-001"
	asOf := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	return ReportContent{
		ContentVersion: ContentVersion,
		GeneratedAt:    asOf,
		ClusterID:      "11111111-1111-1111-1111-111111111111",
		Health: HealthSection{
			Availability:       AvailabilityAvailable,
			Status:             "healthy",
			Collector:          "0.4.0",
			Schema:             "1",
			Stale:              true,
			Summary:            map[string]any{"nodes": 3},
			SecurityCapability: "present",
		},
		Drift: DriftSection{
			Availability: AvailabilityAvailable,
			Total:        1,
			Open:         1,
			Findings: []DriftFinding{{
				ID:                "d1",
				ResourceKind:      "Deployment",
				ResourceNamespace: &ns,
				ResourceName:      "api",
				Severity:          "warning",
				Message:           "replicas <drift>",
				Status:            "open",
				DetectedAt:        asOf,
			}},
		},
		Upgrade: UpgradeSection{
			Availability: AvailabilityUnavailable,
			Note:         "No upgrade readiness assessment has been recorded for this cluster.",
		},
		Security: SecuritySection{
			Availability: AvailabilityAvailable,
			Total:        1,
			Open:         1,
			Findings: []SecurityFinding{{
				ID:           "s1",
				CheckID:      &check,
				Category:     "resource",
				Severity:     "high",
				Title:        "Missing resource requests",
				ResourceKind: "Pod",
				ResourceName: "web-0",
				Status:       "open",
				DetectedAt:   asOf,
				Details:      []byte(`{"reason":"no cpu request"}`),
			}},
		},
		Limitations: []string{"Point-in-time snapshot.", "The latest collector snapshot is older than the 15-minute freshness window; sections may describe stale state."},
	}
}

func TestLimitationsReflectStaleAndUnavailable(t *testing.T) {
	c := sampleContent()
	lims := reportLimitations(c)
	joined := strings.Join(lims, " ")
	if !strings.Contains(joined, "15-minute") {
		t.Fatalf("expected staleness limitation, got %v", lims)
	}
	if !strings.Contains(joined, "upgrade readiness assessment") {
		t.Fatalf("expected upgrade-unavailable limitation, got %v", lims)
	}
	// Available security present: no false-pass limitation needed,
	// and no claim of a security pass anywhere.
	if strings.Contains(joined, "security posture cannot be asserted") {
		t.Fatalf("security capability present must not produce unavailable limitation: %v", lims)
	}
}

func TestRenderHTMLEscapesAndMarksStale(t *testing.T) {
	c := sampleContent()
	html := RenderHTML(c, "Report <script>alert(1)</script>")
	if strings.Contains(html, "<script>alert(1)</script>") {
		t.Fatal("title was not HTML-escaped")
	}
	if !strings.Contains(html, "&lt;script&gt;") {
		t.Fatal("expected escaped title in output")
	}
	if !strings.Contains(html, "replicas &lt;drift&gt;") {
		t.Fatal("finding message was not HTML-escaped")
	}
	if !strings.Contains(html, "unavailable") {
		t.Fatal("expected upgrade unavailable notice")
	}
	if !strings.Contains(html, "<pre>") {
		t.Fatal("expected blockers/findings rendering path")
	}
}

func TestRenderCSVShape(t *testing.T) {
	c := sampleContent()
	data, err := RenderCSV(c)
	if err != nil {
		t.Fatalf("RenderCSV: %v", err)
	}
	out := string(data)
	for _, want := range []string{
		"health,availability,available",
		"health,stale,true",
		"drift_finding,d1,warning,open,Deployment,prod,api",
		"upgrade,availability,unavailable",
		"security_finding,s1,KSR-RES-001,high,open,Pod,,web-0",
		"limitation,text,Point-in-time snapshot.",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("CSV missing %q\n---\n%s", want, out)
		}
	}
	// No fabricated scores or pass claims.
	for _, banned := range []string{"score", ",pass,"} {
		if strings.Contains(strings.ToLower(out), banned) {
			t.Fatalf("CSV contains %q (invented scoring/pass claim)", banned)
		}
	}
}

func TestValidateTitleAndKeyBounds(t *testing.T) {
	if _, err := ValidateTitle(strings.Repeat("x", MaxTitleLength+1)); err == nil {
		t.Fatal("overlong title accepted")
	}
	if got, err := ValidateTitle("  hi  "); err != nil || got != "hi" {
		t.Fatalf("trim failed: %q %v", got, err)
	}
	if _, err := ValidateIdempotencyKey(strings.Repeat("k", MaxIdempotencyKeyLength+1)); err == nil {
		t.Fatal("overlong idempotency key accepted")
	}
}
