package findingevents

import (
	"encoding/json"
	"testing"
	"time"

	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/services/findings"
)

func TestPorteEArricchimento(t *testing.T) {
	e := New(&registroFinto{})
	e.Findings = metaFinti{}
	risolto := riga("10.0.0.2", "tcp/80", "medium")
	risolto.Status, risolto.ResolvedAt = model.FindingResolved, &ora
	fase := NuovaFase(9, 3)
	fase.Registra([]findings.Transizione{
		{Tipo: model.FindingEventNew, Finding: riga("10.0.0.1", "tcp/23", "critical")},
		{Tipo: model.FindingEventResolved, Finding: risolto},
		{Tipo: model.FindingEventChanged, Finding: riga("http://10.0.0.1:8080", "tcp/8080", "low"),
			GravitaPrecedente: "low", Cambi: []string{findings.CambioEvidenze}},
	}, true, nil)

	out, err := esegui(t, e, fase, `{}`)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := out.Data[plugincontract.FindingsPort]; ok {
		t.Fatal("il nodo non deve emettere findings: riaprirebbe i risolti")
	}
	if _, ok := out.Data[PortReopened]; ok {
		t.Fatal("una porta vuota non va emessa")
	}
	nuovi := lista(t, out.Data[PortNew])
	if len(nuovi) != 1 {
		t.Fatalf("new = %v", nuovi)
	}
	n := nuovi[0]
	if n["event"] != "new" || n["owner"] != "team-web" || n["criticality"] != "high" || n["fingerprint"] != riga("10.0.0.1", "tcp/23", "").Fingerprint {
		t.Fatalf("nuovo = %v", n)
	}
	if tags, _ := n["tags"].([]any); len(tags) != 1 || tags[0] != "dmz" {
		t.Fatalf("tags = %v", n["tags"])
	}
	if n["evidence"].(map[string]any)["banner"] != "x" || n["references"].([]any)[0] != "https://example.org" {
		t.Fatalf("evidenze e riferimenti: %v", n)
	}
	// Un nodo a valle ricalcola la stessa impronta dello storico.
	var f plugincontract.Finding
	b, _ := json.Marshal(n)
	_ = json.Unmarshal(b, &f)
	if f.Fingerprint() != n["fingerprint"] {
		t.Fatal("impronta diversa da quella dello storico")
	}
	ris := lista(t, out.Data[PortResolved])
	if len(ris) != 1 || ris[0]["event"] != "resolved" || ris[0]["resolved_at"] != ora.Format(time.RFC3339) || ris[0]["owner"] != "" {
		t.Fatalf("resolved = %v", ris)
	}
	cam := lista(t, out.Data[PortChanged])
	if len(cam) != 1 || cam[0]["previous_severity"] != "low" || cam[0]["changes"].([]any)[0] != "evidence" || cam[0]["owner"] != "team-web" {
		t.Fatalf("changed = %v", cam)
	}
	tutti := lista(t, out.Data[PortEvents])
	if len(tutti) != 3 || tutti[0]["event"] != "new" {
		t.Fatalf("events = %v", tutti)
	}
	res := out.Data[PortResult].(map[string]any)
	if res["total"] != 3 || res["by_event"].(map[string]int)[PortResolved] != 1 || res["by_owner"].(map[string]int)["team-web"] != 2 ||
		res["by_owner"].(map[string]int)[findings.NoValue] != 1 || res["resolution"] != true {
		t.Fatalf("result = %v", res)
	}
}

func TestFiltriELimite(t *testing.T) {
	e := New(&registroFinto{})
	e.Findings = metaFinti{}
	fase := NuovaFase(9, 3)
	fase.Registra([]findings.Transizione{
		{Tipo: model.FindingEventNew, Finding: riga("10.0.0.1", "tcp/23", "critical")},
		{Tipo: model.FindingEventNew, Finding: riga("10.0.0.1", "tcp/21", "high")},
		{Tipo: model.FindingEventNew, Finding: riga("10.0.0.2", "tcp/25", "low")},
		{Tipo: model.FindingEventChanged, Finding: riga("10.0.0.1", "tcp/22", "high"), Cambi: []string{findings.CambioEvidenze}},
	}, true, nil)

	// Solo gravità alta, senza i cambi delle sole evidenze.
	out, err := esegui(t, e, fase, `{"min_severity":"high","ignore_evidence":true}`)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := out.Data[PortChanged]; ok {
		t.Fatal("ignore_evidence: il cambio delle sole evidenze non va riportato")
	}
	if n := lista(t, out.Data[PortNew]); len(n) != 2 || n[0]["key"] != "tcp/23" {
		t.Fatalf("new = %v", n)
	}

	// Per host, e un limite che taglia i meno gravi.
	out, err = esegui(t, e, fase, `{"host":"10.0.0.1","max_findings":1}`)
	if err != nil {
		t.Fatal(err)
	}
	if n := lista(t, out.Data[PortEvents]); len(n) != 1 || n[0]["key"] != "tcp/23" {
		t.Fatalf("events = %v", n)
	}
	if out.Data[PortResult].(map[string]any)["truncated"] != true {
		t.Fatal("truncated atteso")
	}

	// Nessun evento: solo result.
	vuota := NuovaFase(10, 3)
	vuota.Registra(nil, true, nil)
	out, err = esegui(t, e, vuota, `{}`)
	if err != nil || len(out.Data) != 1 || out.Data[PortResult] == nil {
		t.Fatalf("senza eventi: %v %v", out.Data, err)
	}
}
