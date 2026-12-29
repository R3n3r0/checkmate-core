package findings

import (
	"fmt"
	"testing"
	"time"

	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"
)

func TestReportData(t *testing.T) {
	s, db := newStore(t)
	if err := db.AutoMigrate(&model.Node{}); err != nil {
		t.Fatal(err)
	}
	wf := model.Workflow{Name: "porte"}
	db.Create(&wf)
	node := model.Node{WorkflowID: wf.ID, Name: "scan", PluginID: "nmap-scan@subprocess"}
	db.Create(&node)

	nodes := func(fs ...plugincontract.Finding) []NodeOutput {
		return []NodeOutput{{NodeID: node.ID, Ran: true, Output: out(fs...)}}
	}
	if _, err := s.RecordRunNodes(1, wf.ID, model.RunSuccess, nodes(
		finding("10.0.0.1", "tcp/22", plugincontract.SeverityHigh, "SSH"),
		finding("10.0.0.1", "tcp/23", plugincontract.SeverityCritical, "Telnet"),
		finding("10.0.0.2", "tcp/80", plugincontract.SeverityLow, "HTTP"),
	), []uint{node.ID}); err != nil {
		t.Fatal(err)
	}
	// Secondo run: tcp/80 sparisce e viene risolto.
	if _, err := s.RecordRunNodes(2, wf.ID, model.RunSuccess, nodes(
		finding("10.0.0.1", "tcp/22", plugincontract.SeverityHigh, "SSH"),
		finding("10.0.0.1", "tcp/23", plugincontract.SeverityCritical, "Telnet"),
	), []uint{node.ID}); err != nil {
		t.Fatal(err)
	}

	f := Filter{Status: model.FindingOpen, WorkflowID: wf.ID}
	r, err := s.Report(f)
	if err != nil {
		t.Fatal(err)
	}
	if r.Total != 2 || len(r.Findings) != 2 || r.Truncated() {
		t.Fatalf("totale %d, mostrati %d", r.Total, len(r.Findings))
	}
	if r.Findings[0].Key != "tcp/23" {
		t.Fatalf("prima il più grave: %s", r.Findings[0].Key)
	}
	if r.WorkflowName != "porte" {
		t.Fatalf("nome del workflow: %q", r.WorkflowName)
	}
	if r.BySeverity["critical"] != 1 || r.BySeverity["high"] != 1 || r.BySeverity["low"] != 0 {
		t.Fatalf("per gravità: %v", r.BySeverity)
	}
	if r.AssetsTotal != 1 || len(r.Assets) != 1 || r.Assets[0].MaxSeverity != "critical" || r.Assets[0].Open != 2 {
		t.Fatalf("asset: %d %+v", r.AssetsTotal, r.Assets)
	}
	// Nuovi e risolti contano anche i finding ormai risolti.
	if r.NewLastWeek != 3 || r.ResolvedLastWeek != 1 {
		t.Fatalf("nuovi %d, risolti %d", r.NewLastWeek, r.ResolvedLastWeek)
	}
	if len(r.Sources) != 1 || r.Sources[0].PluginID != "nmap-scan@subprocess" || r.Sources[0].NodeName != "scan" || r.Sources[0].Findings != 2 {
		t.Fatalf("metodologia: %+v", r.Sources)
	}

	// I filtri valgono per tutto: lista, conteggi, asset, eventi.
	r, err = s.Report(Filter{Status: model.FindingOpen, MinSeverity: plugincontract.SeverityCritical})
	if err != nil {
		t.Fatal(err)
	}
	if r.Total != 1 || r.Findings[0].Key != "tcp/23" || r.BySeverity["high"] != 0 || r.NewLastWeek != 1 || r.ResolvedLastWeek != 0 {
		t.Fatalf("filtro gravità: %+v", r)
	}
	r, err = s.Report(Filter{Status: model.FindingResolved, Asset: "10.0.0.2"})
	if err != nil {
		t.Fatal(err)
	}
	if r.Total != 1 || r.Findings[0].Key != "tcp/80" || r.ResolvedLastWeek != 1 {
		t.Fatalf("filtro risolti: %+v", r)
	}

	// Un nodo cancellato dal workflow resta nella metodologia, segnalato.
	db.Unscoped().Delete(&node)
	r, err = s.Report(Filter{Status: model.FindingOpen})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Sources) != 1 || !r.Sources[0].Missing {
		t.Fatalf("nodo mancante: %+v", r.Sources)
	}
}

func TestReportTruncated(t *testing.T) {
	s, db := newStore(t)
	if err := db.AutoMigrate(&model.Node{}); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	n := MaxReportFindings + 3
	rows := make([]model.Finding, 0, n)
	for i := range n {
		sev := plugincontract.SeverityLow
		if i < 2 {
			sev = plugincontract.SeverityCritical
		}
		rows = append(rows, model.Finding{
			Fingerprint: fmt.Sprintf("fp%05d", i), WorkflowID: 1, Asset: fmt.Sprintf("10.1.%d.%d", i/250, i%250), Host: fmt.Sprintf("10.1.%d.%d", i/250, i%250),
			Kind: "open-port", Key: "tcp/22", Severity: string(sev), SeverityRank: sev.Rank(), Title: "porta",
			Status: model.FindingOpen, FirstSeen: now, LastSeen: now,
		})
	}
	if err := db.CreateInBatches(rows, 500).Error; err != nil {
		t.Fatal(err)
	}
	r, err := s.Report(Filter{Status: model.FindingOpen})
	if err != nil {
		t.Fatal(err)
	}
	if r.Total != int64(n) || len(r.Findings) != MaxReportFindings || !r.Truncated() {
		t.Fatalf("totale %d, mostrati %d", r.Total, len(r.Findings))
	}
	if r.Findings[0].Severity != "critical" || r.Findings[1].Severity != "critical" {
		t.Fatal("il troncamento deve tenere i più gravi")
	}
	if r.AssetsTotal != int64(n) || len(r.Assets) != MaxReportFindings {
		t.Fatalf("asset: %d, mostrati %d", r.AssetsTotal, len(r.Assets))
	}
	if r.BySeverity["low"] != int64(n-2) {
		t.Fatalf("i conteggi non sono troncati: %v", r.BySeverity)
	}
}
