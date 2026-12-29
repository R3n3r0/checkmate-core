package findings

import (
	"bytes"
	"encoding/csv"
	"testing"

	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"
)

func TestListFilters(t *testing.T) {
	s, _ := newStore(t)
	record(t, s, 1, model.RunSuccess, out(
		finding("10.0.0.1", "tcp/22", plugincontract.SeverityHigh, "OpenSSH vecchio"),
		finding("10.0.0.1", "tcp/80", plugincontract.SeverityLow, "HTTP 100%_ok"),
		plugincontract.Finding{Asset: "10.0.0.2", Kind: "cve", Key: "CVE-2024-6387", Severity: plugincontract.SeverityCritical, Title: "regreSSHion"},
		finding("10.0.0.3", "tcp/443", plugincontract.SeverityInfo, "HTTPS"),
	))
	// tcp/443 viene risolto dal run successivo.
	record(t, s, 2, model.RunSuccess, out(
		finding("10.0.0.1", "tcp/22", plugincontract.SeverityHigh, "OpenSSH vecchio"),
		finding("10.0.0.1", "tcp/80", plugincontract.SeverityLow, "HTTP 100%_ok"),
		plugincontract.Finding{Asset: "10.0.0.2", Kind: "cve", Key: "CVE-2024-6387", Severity: plugincontract.SeverityCritical, Title: "regreSSHion"},
	))

	list := func(q map[string]string) []string {
		t.Helper()
		f, err := ParseFilter(func(k string) string { return q[k] })
		if err != nil {
			t.Fatal(err)
		}
		page, err := s.List(f)
		if err != nil {
			t.Fatal(err)
		}
		keys := make([]string, 0, len(page.Items))
		for _, it := range page.Items {
			keys = append(keys, it.Key)
		}
		if int(page.Total) < len(keys) {
			t.Fatalf("total %d < %d elementi", page.Total, len(keys))
		}
		return keys
	}
	eq := func(name string, got []string, want ...string) {
		t.Helper()
		if len(got) != len(want) {
			t.Fatalf("%s: %v, attesi %v", name, got, want)
		}
		for i := range got {
			if got[i] != want[i] {
				t.Fatalf("%s: %v, attesi %v", name, got, want)
			}
		}
	}

	eq("default: aperti, per gravità", list(nil), "CVE-2024-6387", "tcp/22", "tcp/80")
	eq("resolved", list(map[string]string{"status": "resolved"}), "tcp/443")
	eq("all", list(map[string]string{"status": "all"}), "CVE-2024-6387", "tcp/22", "tcp/80", "tcp/443")
	eq("gravità minima", list(map[string]string{"severity": "high"}), "CVE-2024-6387", "tcp/22")
	eq("asset", list(map[string]string{"asset": "10.0.0.1"}), "tcp/22", "tcp/80")
	eq("kind", list(map[string]string{"kind": "cve"}), "CVE-2024-6387")
	eq("workflow", list(map[string]string{"workflow_id": "2"}))
	eq("search case-insensitive", list(map[string]string{"search": "openssh"}), "tcp/22")
	eq("search sulla key", list(map[string]string{"search": "cve-2024"}), "CVE-2024-6387")
	eq("search con caratteri jolly letterali", list(map[string]string{"search": "100%_"}), "tcp/80")
	eq("% non è un jolly", list(map[string]string{"search": "%"}), "tcp/80")
	eq("paginazione", list(map[string]string{"size": "2", "page": "2"}), "tcp/80")

	for _, bad := range []map[string]string{{"status": "x"}, {"severity": "x"}, {"page": "a"}, {"workflow_id": "-1"}} {
		if _, err := ParseFilter(func(k string) string { return bad[k] }); err == nil {
			t.Errorf("filtro %v accettato", bad)
		}
	}
	f, _ := ParseFilter(func(k string) string { return map[string]string{"size": "100000"}[k] })
	if f.Size != MaxPageSize {
		t.Errorf("size %d, atteso il massimo %d", f.Size, MaxPageSize)
	}
}

func TestCSVInjection(t *testing.T) {
	for in, want := range map[string]string{
		"=1+1": "'=1+1", "+cmd": "'+cmd", "-2": "'-2", "@SUM(A1)": "'@SUM(A1)",
		"\tx": "'\tx", "\rx": "'\rx", "normale": "normale", "": "", "a=b": "a=b",
	} {
		if got := CSVCell(in); got != want {
			t.Errorf("CSVCell(%q) = %q, atteso %q", in, got, want)
		}
	}

	s, _ := newStore(t)
	record(t, s, 1, model.RunSuccess, out(plugincontract.Finding{
		Asset: "=HYPERLINK(\"http://x\")", Kind: "http-header", Key: "@k", Title: "-titolo",
		Evidence: map[string]any{"banner": "x"}, References: []string{"https://a", "https://b"},
	}))
	var buf bytes.Buffer
	if err := s.WriteCSV(&buf, Filter{Status: model.FindingOpen}); err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(&buf).ReadAll()
	if err != nil || len(rows) != 2 {
		t.Fatalf("csv: %v %v", rows, err)
	}
	col := map[string]string{}
	for i, h := range rows[0] {
		col[h] = rows[1][i]
	}
	if col["asset"] != "'=HYPERLINK(\"http://x\")" || col["key"] != "'@k" || col["title"] != "'-titolo" {
		t.Errorf("celle non neutralizzate: %v", col)
	}
	if col["references"] != "https://a https://b" || col["evidence"] != `{"banner":"x"}` {
		t.Errorf("references/evidence: %v", col)
	}
}

func TestSummary(t *testing.T) {
	s, db := newStore(t)
	db.Create(&model.Workflow{Name: "wf"})
	db.Create(&model.WorkflowRun{WorkflowID: 1, Status: model.RunSuccess})
	db.Create(&model.Host{IP: "10.0.0.1"})
	record(t, s, 1, model.RunSuccess, out(
		finding("10.0.0.1", "a", plugincontract.SeverityHigh, "t"),
		finding("10.0.0.1", "b", plugincontract.SeverityLow, "t"),
		finding("10.0.0.2", "c", plugincontract.SeverityCritical, "t"),
		finding("10.0.0.3", "d", plugincontract.SeverityInfo, "t"),
	))
	record(t, s, 2, model.RunSuccess, out(
		finding("10.0.0.1", "a", plugincontract.SeverityHigh, "t"),
		finding("10.0.0.1", "b", plugincontract.SeverityLow, "t"),
		finding("10.0.0.2", "c", plugincontract.SeverityCritical, "t"),
	))

	sum, err := s.Summary(3)
	if err != nil {
		t.Fatal(err)
	}
	if sum.OpenTotal != 3 || sum.Assets != 2 || sum.NewLast24h != 4 || sum.ResolvedLast24h != 1 {
		t.Fatalf("riepilogo %+v", sum)
	}
	if sum.OpenBySeverity["critical"] != 1 || sum.OpenBySeverity["high"] != 1 || sum.OpenBySeverity["medium"] != 0 ||
		sum.OpenBySeverity["low"] != 1 || sum.OpenBySeverity["info"] != 0 {
		t.Fatalf("per gravità %v", sum.OpenBySeverity)
	}
	if len(sum.TopAssets) != 2 || sum.TopAssets[0].Asset != "10.0.0.2" || sum.TopAssets[0].MaxSeverity != "critical" ||
		sum.TopAssets[1].Open != 2 || sum.TopAssets[1].MaxSeverity != "high" {
		t.Fatalf("top asset %+v", sum.TopAssets)
	}
	if len(sum.RecentRuns) != 1 || sum.RecentRuns[0].WorkflowName != "wf" {
		t.Fatalf("run recenti %+v", sum.RecentRuns)
	}
	if sum.Hosts != 1 || sum.Workflows != 1 || sum.Plugins != 3 {
		t.Fatalf("conteggi %+v", sum)
	}
}
