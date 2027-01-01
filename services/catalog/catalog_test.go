package catalog

import (
	"sort"
	"testing"

	"go-va-continous-scanner/dto"
)

// TestBundled verifica che i playbook incorporati (manifest + file) si carichino
// e siano coerenti: è la rete che avvisa se un file viene rinominato, diventa
// JSON non valido o esce dal manifest.
func TestBundled(t *testing.T) {
	src, err := Bundled()
	if err != nil {
		t.Fatalf("Bundled: %v", err)
	}
	entries := src.List()
	if len(entries) == 0 {
		t.Fatal("nessun playbook incorporato")
	}
	if !sort.SliceIsSorted(entries, func(i, j int) bool { return entries[i].Title < entries[j].Title }) {
		t.Error("le voci non sono ordinate per titolo")
	}
	for _, e := range entries {
		if e.ID == "" || e.Title == "" {
			t.Errorf("voce con id/titolo vuoto: %+v", e)
		}
		if e.Price != "free" {
			t.Errorf("%s: price=%q, atteso free", e.ID, e.Price)
		}
		if e.Source != "bundled" {
			t.Errorf("%s: source=%q, atteso bundled", e.ID, e.Source)
		}
		if e.NodeCount <= 0 {
			t.Errorf("%s: NodeCount=%d", e.ID, e.NodeCount)
		}
		// Ogni voce deve avere un playbook importabile, col formato giusto.
		wf, ok := src.Get(e.ID)
		if !ok {
			t.Errorf("%s: Get non trova il playbook", e.ID)
			continue
		}
		if wf.Format != dto.FormatoWorkflow {
			t.Errorf("%s: format=%q, atteso %q", e.ID, wf.Format, dto.FormatoWorkflow)
		}
		if len(wf.Nodes) != e.NodeCount {
			t.Errorf("%s: NodeCount=%d ma il playbook ha %d nodi", e.ID, e.NodeCount, len(wf.Nodes))
		}
	}
}

// TestGetSconosciuto: un ID che non esiste non deve trovare nulla.
func TestGetSconosciuto(t *testing.T) {
	src, err := Bundled()
	if err != nil {
		t.Fatalf("Bundled: %v", err)
	}
	if _, ok := src.Get("non-esiste"); ok {
		t.Error("Get di un ID inesistente ha restituito un playbook")
	}
}

// TestServiceAggrega: il Service espone le voci delle sue origini.
func TestServiceAggrega(t *testing.T) {
	src, err := Bundled()
	if err != nil {
		t.Fatalf("Bundled: %v", err)
	}
	svc := NewService(src)
	if len(svc.List()) != len(src.List()) {
		t.Errorf("Service.List=%d, Source.List=%d", len(svc.List()), len(src.List()))
	}
	if _, ok := svc.Get(src.List()[0].ID); !ok {
		t.Error("Service.Get non trova una voce nota")
	}
}
