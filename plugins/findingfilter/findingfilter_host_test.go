package main

import (
	"path/filepath"
	"testing"

	"go-va-continous-scanner/logger"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/services/findings"

	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

// TestSemanticaHost fa girare il vero store dei finding dell'host: lo scanner
// (nodo 1) emette telnet e la CVE, il filtro (nodo 2) sopprime telnet e alza
// la CVE. Lo storico deve restare quello dello scanner, e un run in cui lo
// scanner non ha guardato non deve risolvere nulla.
func TestSemanticaHost(t *testing.T) {
	logger.InitLogger()
	db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "f.db")), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.Finding{}, &model.FindingEvent{}); err != nil {
		t.Fatal(err)
	}
	store := findings.NewStore(db)
	cfg := `{"rules":[
	  {"match":{"key":"tcp/23"},"action":"suppress","reason":"accettato","expires":"2027-01-01"},
	  {"match":{"kind":"cve"},"action":"set_severity","severity":"critical","reason":"esposto"}]}`

	scanner := plugincontract.Output{Data: map[string]any{"findings": plugincontract.FindingsData([]plugincontract.Finding{telnet, cve})}}
	filtro := esegui(t, cfg, telnet, cve)
	run := func(id uint, nodi ...findings.NodeOutput) {
		t.Helper()
		if _, err := store.RecordRunNodes(id, 1, model.RunSuccess, nodi, []uint{1, 2}); err != nil {
			t.Fatal(err)
		}
	}
	stato := func() map[string]model.Finding {
		var rows []model.Finding
		db.Find(&rows)
		m := map[string]model.Finding{}
		for _, r := range rows {
			m[r.Key] = r
		}
		return m
	}

	run(1, findings.NodeOutput{NodeID: 1, Ran: true, Output: scanner}, findings.NodeOutput{NodeID: 2, Ran: true, Output: filtro})
	s := stato()
	if len(s) != 2 {
		t.Fatalf("finding salvati: %d", len(s))
	}
	for k, f := range s {
		if f.NodeID != 1 {
			t.Fatalf("%s: proprietario %d, atteso lo scanner", k, f.NodeID)
		}
	}
	if s["CVE-2024-6387"].Severity != "high" {
		t.Fatal("la gravità alzata dal filtro non deve finire nello storico")
	}

	// Run 2: lo scanner non ha guardato (niente uscita findings), il filtro
	// gira comunque (per esempio su un secondo ingresso). Nulla si risolve.
	vuoto := plugincontract.Output{Data: map[string]any{"result": "host giù"}}
	run(2, findings.NodeOutput{NodeID: 1, Ran: true, Output: vuoto}, findings.NodeOutput{NodeID: 2, Ran: true, Output: esegui(t, cfg)})
	for k, f := range stato() {
		if f.Status != model.FindingOpen {
			t.Fatalf("%s risolto anche se lo scanner non ha guardato", k)
		}
	}

	// Controprova: un filtro ingenuo che emettesse la lista filtrata su
	// findings diventerebbe proprietario della CVE (gravità più alta) e al run
	// dopo la risolverebbe pur senza che lo scanner abbia guardato.
	ingenuo := func(o plugincontract.Output) plugincontract.Output {
		return plugincontract.Output{Data: map[string]any{"findings": o.Data["kept"]}}
	}
	run(3, findings.NodeOutput{NodeID: 1, Ran: true, Output: scanner}, findings.NodeOutput{NodeID: 2, Ran: true, Output: ingenuo(filtro)})
	if s := stato(); s["CVE-2024-6387"].NodeID != 2 {
		t.Fatalf("controprova: atteso il filtro proprietario, ottenuto %d", s["CVE-2024-6387"].NodeID)
	}
	run(4, findings.NodeOutput{NodeID: 1, Ran: true, Output: vuoto}, findings.NodeOutput{NodeID: 2, Ran: true, Output: ingenuo(esegui(t, cfg))})
	if s := stato(); s["CVE-2024-6387"].Status != model.FindingResolved {
		t.Fatal("controprova: il filtro ingenuo avrebbe dovuto risolvere la CVE")
	}
}
