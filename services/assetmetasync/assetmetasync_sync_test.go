package assetmetasync

import (
	"strings"
	"testing"
)

func TestSincronizza(t *testing.T) {
	a := nuovoAmbiente(t)
	// Un host che esiste già, con note scritte dalla console.
	if _, err := a.store.Create(dtoReq("10.0.0.5", "vecchio", []string{"dmz"}, "low", "nota della console"), "admin"); err != nil {
		t.Fatal(err)
	}
	cfg := `{"fields":["owner","tags","criticality"],"owner_field":"team","criticality_map":{"1":"critical"}}`
	rr := righe(
		map[string]any{"host": "10.0.0.5", "team": "team-infra", "tags": "pci, prod", "criticality": 1.0},
		map[string]any{"host": "https://Web.Example.com/login", "team": "team-web", "criticality": "HIGH"},
		map[string]any{"host": "non un host", "team": "x"},
		map[string]any{"host": "10.0.0.5", "team": "doppione"},
		map[string]any{"host": "10.0.0.9", "criticality": "urgente"},
	)
	rr = append(rr, "riga non oggetto")

	// Prova: nulla scritto, niente audit.
	out, err := a.esegui(t, nelRun(), strings.Replace(cfg, `{`, `{"dry_run":true,`, 1), rr)
	if err != nil {
		t.Fatal(err)
	}
	res := out.Data[PortResult].(map[string]any)
	if res["updated"] != 1 || res["created"] != 1 || res["rejected"] != 4 || res["dry_run"] != true {
		t.Fatalf("riepilogo della prova: %v", res)
	}
	if m := a.meta(t, "10.0.0.5"); m.Owner != "vecchio" || len(a.audit) != 0 {
		t.Fatalf("la prova ha scritto: %+v, audit %d", m, len(a.audit))
	}
	azioni := map[string]string{}
	for _, v := range out.Data[PortChanges].([]any) {
		m := v.(map[string]any)
		azioni[m["host"].(string)+"|"+m["action"].(string)] = "x"
	}
	for _, k := range []string{"10.0.0.5|would_update", "web.example.com|would_create", "non un host|rejected", "10.0.0.5|rejected", "10.0.0.9|rejected"} {
		if azioni[k] == "" {
			t.Errorf("manca %s in changes: %v", k, azioni)
		}
	}

	// Davvero.
	out, err = a.esegui(t, nelRun(), cfg, rr)
	if err != nil {
		t.Fatal(err)
	}
	m := a.meta(t, "10.0.0.5")
	if m.Owner != "team-infra" || m.Tags != ",dmz,pci,prod," || m.Criticality != "critical" || m.CriticalityRank != 4 {
		t.Fatalf("10.0.0.5 dopo la sincronizzazione: %+v", m)
	}
	if m.Notes != "nota della console" || !strings.Contains(m.UpdatedBy, "workflow 7") {
		t.Fatalf("note o autore: %+v", m)
	}
	if w := a.meta(t, "web.example.com"); w.Owner != "team-web" || w.Criticality != "high" {
		t.Fatalf("web.example.com: %+v", w)
	}
	if len(a.audit) != 2 || a.audit[0].Method != "SYNC" || a.audit[0].TargetID != "10.0.0.5" || a.audit[1].Status != 201 ||
		!strings.Contains(a.audit[0].Actor, "run 42") {
		t.Fatalf("audit: %+v", a.audit)
	}

	// Di nuovo con le stesse righe: tutto invariato, nessun audit in più.
	out, err = a.esegui(t, nelRun(), cfg, rr)
	if err != nil {
		t.Fatal(err)
	}
	if res := out.Data[PortResult].(map[string]any); res["unchanged"] != 2 || res["updated"] != 0 || len(a.audit) != 2 {
		t.Fatalf("seconda passata: %v, audit %d", res, len(a.audit))
	}
}

func TestSoloICampiElencati(t *testing.T) {
	a := nuovoAmbiente(t)
	if _, err := a.store.Create(dtoReq("db.example.com", "dba", []string{"db"}, "high", ""), "admin"); err != nil {
		t.Fatal(err)
	}
	// Solo i tag, in sostituzione: owner e criticality della riga ignorati.
	_, err := a.esegui(t, nelRun(), `{"fields":["tags"],"tags_mode":"replace"}`,
		righe(map[string]any{"host": "db.example.com", "owner": "intruso", "criticality": "low", "tags": []any{"Prod", "pci"}}))
	if err != nil {
		t.Fatal(err)
	}
	if m := a.meta(t, "db.example.com"); m.Owner != "dba" || m.Criticality != "high" || m.Tags != ",prod,pci," {
		t.Fatalf("campi fuori da fields toccati: %+v", m)
	}
	// Un valore vuoto non cancella, con clear_empty sì.
	if _, err := a.esegui(t, nelRun(), `{"fields":["owner"]}`, righe(map[string]any{"host": "db.example.com", "owner": ""})); err != nil {
		t.Fatal(err)
	}
	if m := a.meta(t, "db.example.com"); m.Owner != "dba" {
		t.Fatalf("owner vuoto ha cancellato: %+v", m)
	}
	if _, err := a.esegui(t, nelRun(), `{"fields":["owner"],"clear_empty":true}`, righe(map[string]any{"host": "db.example.com", "owner": ""})); err != nil {
		t.Fatal(err)
	}
	if m := a.meta(t, "db.example.com"); m.Owner != "" {
		t.Fatalf("clear_empty non ha cancellato: %+v", m)
	}
	// create_missing false: un host nuovo è scartato.
	out, err := a.esegui(t, nelRun(), `{"fields":["owner"],"create_missing":false}`, righe(map[string]any{"host": "nuovo.example.com", "owner": "x"}))
	if err != nil {
		t.Fatal(err)
	}
	if res := out.Data[PortResult].(map[string]any); res["rejected"] != 1 || res["created"] != 0 {
		t.Fatalf("create_missing false: %v", res)
	}
	// Campi annidati e lista di liste di collect.
	if _, err := a.esegui(t, nelRun(), `{"fields":["owner"],"host_field":"ci.ip","owner_field":"ci.group"}`,
		[]any{[]any{map[string]any{"ci": map[string]any{"ip": "192.0.2.10", "group": "noc"}}}}); err != nil {
		t.Fatal(err)
	}
	if m := a.meta(t, "192.0.2.10"); m.Owner != "noc" {
		t.Fatalf("campo annidato: %+v", m)
	}
}
