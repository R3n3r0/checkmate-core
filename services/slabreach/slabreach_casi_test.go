package slabreach

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/examplekit"
	"go-va-continous-scanner/plugins/findingkit"
	"go-va-continous-scanner/services/agent"
	"go-va-continous-scanner/services/findings"
)

func TestTroncatoNonEmetteFindings(t *testing.T) {
	src := &sorgenteFinta{righe: []dto.FindingDTO{scaduto(1, "high", "cve", "CVE-1", 40)}, altri: true}
	e := New(&registroFinto{})
	e.Findings = src
	out := esegui(t, e, `{}`)
	if _, ok := out.Data[plugincontract.FindingsPort]; ok {
		t.Fatal("con la lista troncata findings deve mancare")
	}
	if src.limite != DefaultMaxFindings {
		t.Fatalf("limite di default: %d", src.limite)
	}
	if !strings.Contains(out.Data[PortResult].(map[string]any)["warning"].(string), "non emessa") {
		t.Fatalf("avviso: %+v", out.Data[PortResult])
	}
}

func TestNessunRitardoEmetteListaVuota(t *testing.T) {
	e := New(&registroFinto{})
	e.Findings = &sorgenteFinta{}
	out := esegui(t, e, ``)
	if fs, ok := out.Data[plugincontract.FindingsPort].([]any); !ok || len(fs) != 0 {
		t.Fatalf("attesa lista vuota: %#v", out.Data)
	}
}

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
	for _, cfg := range []string{`{"min_severity":"grave"}`, `{"max_findings":5001}`, `{"max_findings":-1}`, `{"kind":"sla-breach"}`, `{"sconosciuto":1}`} {
		if err := e.ValidaConfig(ID, json.RawMessage(cfg)); err == nil {
			t.Errorf("%s accettata", cfg)
		}
	}
	if err := e.ValidaConfig(ID, json.RawMessage(`{"min_severity":"HIGH","host":"10.0.0.5"}`)); err != nil {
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
	if m, ok := e.ManifestOf(ID); !ok || m.Category != plugincontract.CategoryDiff {
		t.Fatalf("manifest: %+v", m)
	}
	if en, ok := e.Get(ID); !ok || en.Runtime != agent.RuntimeBuiltin {
		t.Fatalf("entry: %+v", en)
	}
	if findingkit.KindSLA != findings.KindSLA {
		t.Fatal("i plugin di analisi devono riconoscere il kind dei ritardi")
	}
	if e.ChiamateParallele("altro@subprocess") != 1 {
		t.Fatal("concorrenza delegata")
	}

	// Sotto l'agente: l'agente delega a questo decoratore la validazione e
	// l'esecuzione dei nodi che non sono suoi.
	a := agent.New(e)
	if err := a.ValidaConfig(ID, json.RawMessage(`{"max_findings":0}`)); err != nil {
		t.Fatal(err)
	}
	if err := a.ValidaConfig(ID, json.RawMessage(`{"max_findings":99999}`)); err == nil {
		t.Fatal("l'agente deve delegare la validazione")
	}
	if _, ok := a.Get(ID); !ok {
		t.Fatal("il nodo deve comparire nel catalogo dell'agente")
	}
}

func TestEsempiManifest(t *testing.T) {
	examplekit.Verifica(t, Manifest(), func(raw json.RawMessage) error {
		var c Config
		if err := examplekit.Stretto(raw, &c); err != nil {
			return err
		}
		_, _, _, err := parseConfig(raw)
		return err
	})
}
