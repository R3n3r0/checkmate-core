package report

import (
	"strings"
	"testing"
	"time"

	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/services/findings"
)

var now = time.Date(2026, 11, 25, 10, 30, 0, 0, time.UTC)

func item(id uint, asset, sev, title string) dto.FindingDTO {
	return dto.FindingDTO{
		ID: id, WorkflowID: 1, Asset: asset, Host: findings.HostOf(asset), Kind: "open-port", Key: "tcp/22", Severity: sev,
		Title: title, Detail: "dettaglio\ncon a capo", Port: 22, Protocol: "tcp", Status: model.FindingOpen,
		Evidence: map[string]any{"banner": "SSH-2.0-OpenSSH_7.4"}, References: []string{"https://example.org/cve"},
		FirstSeen: now.Add(-48 * time.Hour), LastSeen: now,
	}
}

func sample() *findings.ReportData {
	return &findings.ReportData{
		GeneratedAt: now,
		Filter:      findings.Filter{Status: model.FindingOpen, MinSeverity: plugincontract.SeverityLow},
		Total:       3,
		Findings: []dto.FindingDTO{
			item(1, "10.0.0.2", "critical", "OpenSSH vulnerabile"),
			item(2, "10.0.0.1", "high", "Telnet esposto"),
			item(3, "10.0.0.2", "low", "Banner verboso"),
		},
		BySeverity:  map[string]int64{"critical": 1, "high": 1, "low": 1},
		AssetsTotal: 2,
		Assets: []dto.AssetSummary{
			{Asset: "10.0.0.2", Open: 2, MaxSeverity: "critical"},
			{Asset: "10.0.0.1", Open: 1, MaxSeverity: "high"},
		},
		NewLastWeek: 3, ResolvedLastWeek: 1,
		Sources: []findings.ReportSource{
			{WorkflowID: 1, WorkflowName: "porte", NodeID: 4, NodeName: "scan", PluginID: "nmap-scan@subprocess", Findings: 3},
			{WorkflowID: 1, WorkflowName: "porte", NodeID: 9, Missing: true, Findings: 1},
		},
	}
}

func TestBuildGroupsByAssetInTableOrder(t *testing.T) {
	r := Build(sample(), "  ")
	if r.Title != DefaultTitle {
		t.Fatalf("titolo di default: %q", r.Title)
	}
	if len(r.Groups) != 2 || r.Groups[0].Asset != "10.0.0.2" || r.Groups[1].Asset != "10.0.0.1" {
		t.Fatalf("gruppi nell'ordine della tabella degli asset: %+v", r.Groups)
	}
	if got := r.Groups[0].Findings; len(got) != 2 || got[0].Severity != "critical" || got[1].Severity != "low" {
		t.Fatalf("dentro l'asset, dal più grave: %+v", got)
	}
	if r.Groups[0].Findings[0].Port != "22/tcp" {
		t.Fatalf("porta: %q", r.Groups[0].Findings[0].Port)
	}
	if r.Truncated || r.TruncationNote() != "" {
		t.Fatal("non è troncato")
	}
	if len(r.Filters) != 2 || r.Filters[1].Value != "Bassa" {
		t.Fatalf("filtri: %+v", r.Filters)
	}
}

func TestEvidenceTruncated(t *testing.T) {
	d := sample()
	// Caratteri di più byte a cavallo del taglio: non si spezzano.
	d.Findings[0].Evidence = map[string]any{"body": strings.Repeat("è", 3000)}
	r := Build(d, "x")
	it := r.Groups[0].Findings[0]
	if !it.EvidenceTruncated || len(it.Evidence) > MaxEvidenceBytes {
		t.Fatalf("evidence di %d byte, troncata=%v", len(it.Evidence), it.EvidenceTruncated)
	}
	if !strings.HasPrefix(it.Evidence, `{"body":"èè`) || strings.ContainsRune(it.Evidence, '�') {
		t.Fatalf("evidence spezzata: %q", it.Evidence[:20])
	}
}

func TestTitleNormalized(t *testing.T) {
	if got := NormalizeTitle("a\x00b‮c\td"); got != "abc d" {
		t.Fatalf("caratteri di controllo e bidi tolti: %q", got)
	}
	if got := NormalizeTitle(strings.Repeat("ü", 500)); len([]rune(got)) != MaxTitleRunes {
		t.Fatalf("titolo lungo %d", len([]rune(got)))
	}
}
