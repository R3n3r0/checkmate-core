package findingsreport

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/examplekit"
	"go-va-continous-scanner/services/agent"
	"go-va-continous-scanner/services/findings"
	"go-va-continous-scanner/services/slabreach"
)

func TestErrori(t *testing.T) {
	e := New(&registroFinto{})
	if _, err := e.Execute(context.Background(), ID, plugincontract.Input{}); err == nil {
		t.Fatal("senza store il nodo deve fallire")
	}
	e.Findings = &sorgenteFinta{err: errors.New("database is locked: SELECT * FROM findings")}
	_, err := e.Execute(context.Background(), ID, plugincontract.Input{})
	if err == nil || strings.Contains(err.Error(), "SELECT") {
		t.Fatalf("errore: %v", err)
	}
	e.Findings = &sorgenteFinta{errCSV: errors.New("SELECT rotta")}
	if _, err := e.Execute(context.Background(), ID, plugincontract.Input{Config: json.RawMessage(`{"attachment":"csv"}`)}); err == nil || strings.Contains(err.Error(), "SELECT") {
		t.Fatalf("errore del CSV: %v", err)
	}
	for _, cfg := range []string{
		`{"min_severity":"grave"}`, `{"max_findings":5001}`, `{"compare_days":366}`, `{"compare_days":-1}`,
		`{"include_resolved_days":400}`, `{"include_resolved_days":7,"overdue":true}`, `{"attachment":"exe"}`,
		`{"max_attachment_bytes":20971520}`, `{"max_attachment_bytes":10}`, `{"workflow_ids":[0]}`, `{"hosts":[""]}`,
		`{"tag":"due parole"}`, `{"criticality":"urgente"}`, `{"sconosciuto":1}`,
	} {
		if err := e.ValidaConfig(ID, json.RawMessage(cfg)); err == nil {
			t.Errorf("%s accettata", cfg)
		}
	}
	if err := e.ValidaConfig(ID, json.RawMessage(`{"min_severity":"HIGH","hosts":["-"],"attachment":"PDF","criticality":"-"}`)); err != nil {
		t.Fatal(err)
	}
}

func TestDecoratore(t *testing.T) {
	inner := &registroFinto{}
	e := New(inner)
	if _, err := e.Execute(context.Background(), "altro@subprocess", plugincontract.Input{}); err != nil || len(inner.chiamate) != 1 {
		t.Fatalf("delega: %v %v", err, inner.chiamate)
	}
	l := e.List()
	if len(l) != 3 || l[0].ID != "altro@subprocess" || l[1].ID != ID {
		t.Fatalf("elenco: %+v", l)
	}
	if m, ok := e.ManifestOf(ID); !ok || m.Category != plugincontract.CategoryTransform {
		t.Fatalf("manifest: %+v", m)
	}
	if en, ok := e.Get(ID); !ok || en.Runtime != agent.RuntimeBuiltin {
		t.Fatalf("entry: %+v", en)
	}
	if e.ChiamateParallele(ID) != 2 || e.ChiamateParallele("altro@subprocess") != 1 {
		t.Fatal("concorrenza")
	}

	// La catena dell'avvio: registry, sla-breaches, findings-report, agente.
	a := agent.New(New(slabreach.New(inner)))
	if err := a.ValidaConfig(ID, json.RawMessage(`{"compare_days":999}`)); err == nil {
		t.Fatal("l'agente deve delegare la validazione")
	}
	if err := a.ValidaConfig(slabreach.ID, json.RawMessage(`{"max_findings":99999}`)); err == nil {
		t.Fatal("e il decoratore a sla-breaches")
	}
	for _, id := range []string{ID, slabreach.ID, agent.ID} {
		if _, ok := a.Get(id); !ok {
			t.Fatalf("%s manca dal catalogo", id)
		}
	}
}

func TestEsempiManifest(t *testing.T) {
	examplekit.Verifica(t, Manifest(), func(raw json.RawMessage) error {
		var c Config
		if err := examplekit.Stretto(raw, &c); err != nil {
			return err
		}
		_, err := parseConfig(raw)
		return err
	})
}

func TestConfigTriage(t *testing.T) {
	for raw, atteso := range map[string]string{
		`{}`:                          findings.TriageActive,
		`{"triage":"all"}`:            "",
		`{"triage":"Suppressed"}`:     findings.TriageSuppressed,
		`{"triage":"false_positive"}`: "false_positive",
	} {
		imp, err := parseConfig(json.RawMessage(raw))
		if err != nil || imp.filtro.Triage != atteso {
			t.Fatalf("%s: triage %q, err %v (atteso %q)", raw, imp.filtro.Triage, err, atteso)
		}
	}
	if _, err := parseConfig(json.RawMessage(`{"triage":"boh"}`)); err == nil {
		t.Fatal("triage non valido accettato")
	}
}
