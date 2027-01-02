package reports

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	htmlpkg "html"
	"strconv"
	"strings"
	"time"
)

// RenderHTML produces a standalone printable report document.
// All stored content is HTML-escaped before interpolation. The
// print stylesheet lets users save a PDF from the browser; no
// server-side PDF dependency is added in v1.
func RenderHTML(c ReportContent, title string) string {
	var b strings.Builder
	b.WriteString("<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">\n")
	b.WriteString("<title>" + esc(titleOrDefault(title, c)) + "</title>\n")
	b.WriteString(`<style>
body{font-family:system-ui,-apple-system,sans-serif;margin:2rem;color:#111;line-height:1.45}
h1{font-size:1.4rem}h2{font-size:1.1rem;margin-top:2rem;border-bottom:1px solid #ccc;padding-bottom:.25rem}
table{border-collapse:collapse;width:100%;font-size:.9rem}
th,td{border:1px solid #ddd;padding:.35rem .5rem;text-align:left;vertical-align:top}
th{background:#f4f4f5}
.badge{display:inline-block;padding:.1rem .45rem;border-radius:.5rem;background:#e4e4e7;font-size:.8rem}
.stale{background:#fef3c7}.unavailable{background:#fee2e2}.nodata{background:#e0e7ff}
.note{color:#52525b;font-size:.9rem}
@media print{body{margin:1rem}}
</style></head><body>\n`)
	b.WriteString("<h1>" + esc(titleOrDefault(title, c)) + "</h1>\n")
	b.WriteString("<p>Generated " + esc(c.GeneratedAt.Format("2006-01-02 15:04:05Z")) +
		" &middot; Cluster " + esc(c.ClusterID) + "</p>\n")

	// Health
	b.WriteString("<section><h2>Cluster health " + availBadge(c.Health.Availability) + "</h2>\n")
	if c.Health.Availability == AvailabilityAvailable {
		b.WriteString("<table><tr><th>Status</th><td>" + esc(c.Health.Status) + "</td></tr>")
		b.WriteString("<tr><th>Collected at</th><td>" + esc(fmtTime(c.Health.AsOf)) + "</td></tr>")
		b.WriteString("<tr><th>Collector</th><td>" + esc(c.Health.Collector) + "</td></tr>")
		b.WriteString("<tr><th>Schema</th><td>" + esc(c.Health.Schema) + "</td></tr>")
		b.WriteString("<tr><th>Stale (&gt;15m)</th><td>" + esc(strconv.FormatBool(c.Health.Stale)) + "</td></tr>")
		b.WriteString("<tr><th>Security metadata</th><td>" + esc(c.Health.SecurityCapability) + "</td></tr>")
		b.WriteString("<tr><th>Summary</th><td><pre>" + esc(jsonString(c.Health.Summary)) + "</pre></td></tr></table>\n")
	} else {
		b.WriteString("<p class=\"note\">" + esc(c.Health.Note) + "</p>\n")
	}
	b.WriteString("</section>\n")

	// Drift
	b.WriteString("<section><h2>Configuration drift " + availBadge(c.Drift.Availability) + "</h2>\n")
	if len(c.Drift.Findings) > 0 {
		b.WriteString("<table><tr><th>Severity</th><th>Status</th><th>Resource</th><th>Message</th><th>Detected</th></tr>")
		for _, f := range c.Drift.Findings {
			b.WriteString("<tr><td>" + esc(f.Severity) + "</td><td>" + esc(f.Status) + "</td><td>" +
				esc(f.ResourceKind+" "+nsName(f.ResourceNamespace, f.ResourceName)) +
				"</td><td>" + esc(f.Message) + "</td><td>" + esc(f.DetectedAt.Format("2006-01-02 15:04:05Z")) + "</td></tr>")
		}
		b.WriteString("</table>\n")
	} else {
		b.WriteString("<p class=\"note\">" + esc(c.Drift.Note) + "</p>\n")
	}
	b.WriteString("</section>\n")

	// Upgrade
	b.WriteString("<section><h2>Upgrade readiness " + availBadge(c.Upgrade.Availability) + "</h2>\n")
	if c.Upgrade.Availability == AvailabilityAvailable {
		b.WriteString("<table><tr><th>Status</th><td>" + esc(c.Upgrade.Status) + "</td></tr>")
		b.WriteString("<tr><th>Current</th><td>" + esc(c.Upgrade.CurrentVersion) + "</td></tr>")
		b.WriteString("<tr><th>Target</th><td>" + esc(c.Upgrade.TargetVersion) + "</td></tr>")
		b.WriteString("<tr><th>Dataset</th><td>" + esc(c.Upgrade.DatasetVersion) + "</td></tr>")
		b.WriteString("<tr><th>Evaluated</th><td>" + esc(fmtTime(c.Upgrade.AsOf)) + "</td></tr>")
		b.WriteString("<tr><th>Blockers</th><td><pre>" + esc(string(c.Upgrade.Blockers)) + "</pre></td></tr>")
		b.WriteString("<tr><th>Findings</th><td><pre>" + esc(string(c.Upgrade.Findings)) + "</pre></td></tr></table>\n")
	} else {
		b.WriteString("<p class=\"note\">" + esc(c.Upgrade.Note) + "</p>\n")
	}
	b.WriteString("</section>\n")

	// Security
	b.WriteString("<section><h2>Security &amp; reliability " + availBadge(c.Security.Availability) + "</h2>\n")
	if c.Security.Note != "" {
		b.WriteString("<p class=\"note\">" + esc(c.Security.Note) + "</p>\n")
	}
	if len(c.Security.Findings) > 0 {
		b.WriteString("<table><tr><th>Check</th><th>Severity</th><th>Status</th><th>Resource</th><th>Title</th></tr>")
		for _, f := range c.Security.Findings {
			check := ""
			if f.CheckID != nil {
				check = *f.CheckID
			}
			b.WriteString("<tr><td>" + esc(check) + "</td><td>" + esc(f.Severity) + "</td><td>" +
				esc(f.Status) + "</td><td>" +
				esc(f.ResourceKind+" "+nsName(f.ResourceNamespace, f.ResourceName)) +
				"</td><td>" + esc(f.Title) + "</td></tr>")
		}
		b.WriteString("</table>\n")
	}
	b.WriteString("</section>\n")

	// Limitations
	b.WriteString("<section><h2>Limitations</h2><ul>")
	for _, lim := range c.Limitations {
		b.WriteString("<li>" + esc(lim) + "</li>")
	}
	b.WriteString("</ul></section>\n</body></html>\n")
	return b.String()
}

// RenderCSV flattens all finding sections into one CSV document
// with a section column. Section header rows record
// availability/staleness so the export is self-describing.
func RenderCSV(c ReportContent) ([]byte, error) {
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	write := func(rec []string) error { return w.Write(rec) }

	if err := write([]string{"section", "field", "value"}); err != nil {
		return nil, err
	}
	kv := func(section, field, value string) error {
		return write([]string{section, field, value})
	}
	_ = kv("meta", "generated_at", c.GeneratedAt.Format("2006-01-02T15:04:05Z07:00"))
	_ = kv("meta", "cluster_id", c.ClusterID)
	_ = kv("meta", "content_version", c.ContentVersion)

	_ = kv("health", "availability", c.Health.Availability)
	if c.Health.Availability == AvailabilityAvailable {
		_ = kv("health", "status", c.Health.Status)
		_ = kv("health", "as_of", fmtTime(c.Health.AsOf))
		_ = kv("health", "stale", strconv.FormatBool(c.Health.Stale))
		_ = kv("health", "collector_version", c.Health.Collector)
		_ = kv("health", "schema_version", c.Health.Schema)
		_ = kv("health", "security_capability", c.Health.SecurityCapability)
		_ = kv("health", "summary_json", jsonString(c.Health.Summary))
	} else {
		_ = kv("health", "note", c.Health.Note)
	}

	_ = kv("drift", "availability", c.Drift.Availability)
	_ = kv("drift", "total", strconv.Itoa(c.Drift.Total))
	_ = kv("drift", "open", strconv.Itoa(c.Drift.Open))
	if err := write([]string{"section", "id", "severity", "status", "resource_kind", "resource_namespace", "resource_name", "message", "detected_at"}); err != nil {
		return nil, err
	}
	for _, f := range c.Drift.Findings {
		ns := ""
		if f.ResourceNamespace != nil {
			ns = *f.ResourceNamespace
		}
		if err := write([]string{"drift_finding", f.ID, f.Severity, f.Status,
			f.ResourceKind, ns, f.ResourceName, f.Message,
			f.DetectedAt.Format("2006-01-02T15:04:05Z07:00")}); err != nil {
			return nil, err
		}
	}

	_ = kv("upgrade", "availability", c.Upgrade.Availability)
	if c.Upgrade.Availability == AvailabilityAvailable {
		_ = kv("upgrade", "status", c.Upgrade.Status)
		_ = kv("upgrade", "current_version", c.Upgrade.CurrentVersion)
		_ = kv("upgrade", "target_version", c.Upgrade.TargetVersion)
		_ = kv("upgrade", "dataset_version", c.Upgrade.DatasetVersion)
		_ = kv("upgrade", "as_of", fmtTime(c.Upgrade.AsOf))
		_ = kv("upgrade", "blockers_json", string(c.Upgrade.Blockers))
		_ = kv("upgrade", "findings_json", string(c.Upgrade.Findings))
	} else {
		_ = kv("upgrade", "note", c.Upgrade.Note)
	}

	_ = kv("security", "availability", c.Security.Availability)
	_ = kv("security", "total", strconv.Itoa(c.Security.Total))
	_ = kv("security", "open", strconv.Itoa(c.Security.Open))
	if err := write([]string{"section", "id", "check_id", "severity", "status", "resource_kind", "resource_namespace", "resource_name", "title", "detected_at"}); err != nil {
		return nil, err
	}
	for _, f := range c.Security.Findings {
		check, ns := "", ""
		if f.CheckID != nil {
			check = *f.CheckID
		}
		if f.ResourceNamespace != nil {
			ns = *f.ResourceNamespace
		}
		if err := write([]string{"security_finding", f.ID, check, f.Severity,
			f.Status, f.ResourceKind, ns, f.ResourceName, f.Title,
			f.DetectedAt.Format("2006-01-02T15:04:05Z07:00")}); err != nil {
			return nil, err
		}
	}
	for _, lim := range c.Limitations {
		_ = kv("limitation", "text", lim)
	}
	w.Flush()
	if err := w.Error(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func esc(s string) string { return htmlpkg.EscapeString(s) }

func titleOrDefault(title string, c ReportContent) string {
	if strings.TrimSpace(title) != "" {
		return title
	}
	return "Cluster report — " + c.ClusterID
}

func availBadge(availability string) string {
	class := ""
	switch availability {
	case AvailabilityUnavailable:
		class = " unavailable"
	case AvailabilityNoData:
		class = " nodata"
	}
	return `<span class="badge` + class + `">` + esc(availability) + "</span>"
}

func nsName(ns *string, name string) string {
	if ns != nil && *ns != "" {
		return *ns + "/" + name
	}
	return name
}

func fmtTime(t *time.Time) string {
	if t == nil {
		return ""
	}
	return t.Format("2006-01-02 15:04:05Z")
}

func jsonString(v any) string {
	if v == nil {
		return ""
	}
	raw, err := json.Marshal(v)
	if err != nil {
		return ""
	}
	return string(raw)
}
