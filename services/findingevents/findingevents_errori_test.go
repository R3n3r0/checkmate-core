package findingevents

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/examplekit"
	"go-va-continous-scanner/services/agent"
	"go-va-continous-scanner/services/findings"
	"go-va-continous-scanner/services/slabreach"
)

func TestErrori(t *testing.T) {
	e := New(&registroFinto{})
	if _, err := esegui(t, e, NuovaFase(1, 1), `{}`); err == nil {
		t.Fatal("senza store deve fallire")
	}
	e.Findings = metaFinti{}
	if _, err := esegui(t, e, nil, `{}`); err == nil || !strings.Contains(err.Error(), "run di workflow") {
		t.Fatalf("fuori da un run: %v", err)
	}
	if _, err := esegui(t, e, NuovaFase(1, 1), `{}`); err == nil || !strings.Contains(err.Error(), "non sono stati registrati") {
		t.Fatalf("fase vuota: %v", err)
	}
	fallita := NuovaFase(1, 1)
	fallita.Registra(nil, true, errors.New("database is locked"))
	if _, err := esegui(t, e, fallita, `{}`); err == nil || strings.Contains(err.Error(), "locked") {
		t.Fatalf("errore del database: %v", err)
	}
	con := NuovaFase(1, 1)
	con.Registra([]findings.Transizione{{Tipo: model.FindingEventNew, Finding: riga("10.0.0.1", "tcp/23", "high")}}, false, nil)
	out, err := esegui(t, e, con, `{}`)
	if err != nil || out.Data[PortResult].(map[string]any)["resolution"] != false {
		t.Fatalf("esiti con errori: %v %v", out.Data, err)
	}
	e.Findings = metaFinti{err: errors.New("x")}
	if _, err := esegui(t, e, con, `{}`); err == nil {
		t.Fatal("metadati illeggibili: deve fallire")
	}
	for _, c := range []string{`{"min_severity":"urgente"}`, `{"max_findings":99999}`, `{"sconosciuto":1}`, `{"kind":"` + strings.Repeat("k", 101) + `"}`} {
		if err := e.ValidaConfig(ID, json.RawMessage(c)); err == nil {
			t.Errorf("config %s accettata", c)
		}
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
	if !Barriera(ID) || Barriera("altro@subprocess") {
		t.Fatal("Barriera")
	}
	for _, p := range Manifest().Outputs {
		if p.Name == plugincontract.FindingsPort {
			t.Fatal("nessuna uscita findings")
		}
	}

	// Sotto sla-breaches e l'agente, come all'avvio.
	a := agent.New(slabreach.New(e))
	if err := a.ValidaConfig(ID, json.RawMessage(`{"max_findings":99999}`)); err == nil {
		t.Fatal("la validazione deve arrivare al nodo")
	}
	if _, ok := a.Get(ID); !ok {
		t.Fatal("il nodo deve comparire nel catalogo")
	}
	if a.ChiamateParallele(ID) != 4 {
		t.Fatal("concorrenza delegata")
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
