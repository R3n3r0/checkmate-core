package slabreach

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/services/findings"
)

func TestRitardiComeFinding(t *testing.T) {
	src := &sorgenteFinta{righe: []dto.FindingDTO{
		scaduto(1, "low", "open-port", "tcp/23", 200),
		scaduto(2, "critical", "cve", "CVE-2024-6387", 10),
	}}
	e := New(&registroFinto{})
	e.Findings = src
	e.now = func() time.Time { return ora }

	out := esegui(t, e, `{"min_severity":"low","workflow_id":2,"kind":"","max_findings":10}`)
	if src.filtro.MinSeverity != "low" || src.filtro.WorkflowID != 2 || src.limite != 10 {
		t.Fatalf("filtro: %+v %d", src.filtro, src.limite)
	}
	b, _ := json.Marshal(out.Data[plugincontract.FindingsPort])
	var fs []plugincontract.Finding
	if err := json.Unmarshal(b, &fs); err != nil || len(fs) != 2 {
		t.Fatalf("findings: %s %v", b, err)
	}
	if fs[0].Severity != "critical" || fs[0].Kind != findings.KindSLA || fs[0].Key != strings.Repeat("c", 32) {
		t.Fatalf("primo: %+v", fs[0])
	}
	f := fs[1]
	if f.Asset != "10.0.0.5" || f.Port != 23 || !strings.HasPrefix(f.Title, "SLA superato: ") || f.Evidence["sla_days"] != float64(180) {
		t.Fatalf("ritardo: %+v", f)
	}
	if !strings.Contains(f.Detail, "entro 180 giorni") || len(f.References) != 2 {
		t.Fatalf("dettaglio: %+v", f)
	}
	sommario := out.Data[PortResult].(map[string]any)
	if sommario["overdue"] != 2 || sommario["truncated"] != false || sommario["by_severity"].(map[string]int)["critical"] != 1 {
		t.Fatalf("sommario: %+v", sommario)
	}
	// I giorni di ritardo stanno solo nella tabella: titolo, dettaglio ed
	// evidenze restano uguali da un giorno all'altro.
	e.now = func() time.Time { return ora.AddDate(0, 0, 3) }
	out2 := esegui(t, e, `{"min_severity":"low","workflow_id":2,"max_findings":10}`)
	b2, _ := json.Marshal(out2.Data[plugincontract.FindingsPort])
	if string(b) != string(b2) {
		t.Fatalf("i finding cambiano col passare dei giorni:\n%s\n%s", b, b2)
	}
	var tab struct{ Rows []map[string]any }
	json.Unmarshal(out2.Render, &tab)
	if len(tab.Rows) != 2 || tab.Rows[0]["days_overdue"] != float64(23) {
		t.Fatalf("tabella: %+v", tab.Rows)
	}
}

// I ritardi portano owner, tags e criticality dell'host del finding
// d'origine, per instradarli a valle; vuoti ma presenti se l'host non ne ha.
func TestRitardiConMetadatiAsset(t *testing.T) {
	conMeta := scaduto(1, "critical", "cve", "CVE-1", 40)
	conMeta.Owner, conMeta.Tags, conMeta.Criticality = "team-web", []string{"dmz", "pci"}, "high"
	src := &sorgenteFinta{righe: []dto.FindingDTO{conMeta, scaduto(2, "low", "open-port", "tcp/23", 200)}}
	e := New(&registroFinto{})
	e.Findings = src
	e.now = func() time.Time { return ora }

	out := esegui(t, e, `{}`)
	b, _ := json.Marshal(out.Data[plugincontract.FindingsPort])
	var fs []map[string]any
	if err := json.Unmarshal(b, &fs); err != nil || len(fs) != 2 {
		t.Fatalf("findings: %s %v", b, err)
	}
	if fs[0]["owner"] != "team-web" || fs[0]["criticality"] != "high" || len(fs[0]["tags"].([]any)) != 2 {
		t.Fatalf("primo: %v", fs[0])
	}
	if fs[1]["owner"] != "" || fs[1]["criticality"] != "" || len(fs[1]["tags"].([]any)) != 0 {
		t.Fatalf("secondo: %v", fs[1])
	}
	// L'impronta non cambia: i metadati non fanno parte del finding.
	var f plugincontract.Finding
	b0, _ := json.Marshal(fs[0])
	_ = json.Unmarshal(b0, &f)
	if f.Key != conMeta.Fingerprint || f.Kind != findings.KindSLA {
		t.Fatalf("finding: %+v", f)
	}
}
