package flow

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/model"
)

func TestVersioniEImport(t *testing.T) {
	s, _, _ := servizioParametri(t)
	req := &dto.WorkflowCreateRequest{Name: "uno",
		Params: []dto.WorkflowParam{{Name: "domain", Type: ParamString, Required: true}},
		Nodes: []dto.NodeCreateDTO{
			{Key: "a", Name: "A", PluginID: "eco@so", Config: json.RawMessage(`{"target":"{{params.domain}}"}`), PosX: 10},
			{Key: "b", Name: "B", PluginID: "eco@so", Config: json.RawMessage(`{"target":"{{params.domain}}"}`), PosX: 300},
		},
		Edges: []dto.EdgeCreateDTO{{FromKey: "a", FromPort: "out", ToKey: "b", ToPort: "x"}},
	}
	wf, err := s.CreateDa(req, "alice")
	if err != nil {
		// La porta x non esiste nel manifest di prova: senza edge.
		req.Edges = nil
		if wf, err = s.CreateDa(req, "alice"); err != nil {
			t.Fatal(err)
		}
	}
	nodoA := wf.Nodes[0].ID
	upd := &dto.WorkflowUpdateRequest{Name: "due", Params: req.Params, Nodes: []dto.NodeCreateDTO{
		{ID: nodoA, Key: "a", Name: "A", PluginID: "eco@so", Config: json.RawMessage(`{"target":"{{params.domain}}"}`)}}}
	if _, err := s.UpdateDa(wf.ID, upd, "bob"); err != nil {
		t.Fatal(err)
	}
	vs, err := s.Versioni(wf.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(vs) != 2 || vs[0].Version != 2 || vs[0].Name != "due" || vs[0].Actor != "bob" || vs[1].Actor != "alice" || vs[1].NodeCount != 2 {
		t.Fatalf("versioni = %+v", vs)
	}
	r, err := s.Ripristina(wf.ID, 1, "carol")
	if err != nil {
		t.Fatal(err)
	}
	if r.Name != "uno" || len(r.Nodes) != 2 {
		t.Fatalf("ripristino = %+v", r)
	}
	// Il nodo che c'era ancora conserva l'ID: finding e stato restano suoi.
	if r.Nodes[0].ID != nodoA && r.Nodes[1].ID != nodoA {
		t.Fatalf("il nodo A ha cambiato ID: %+v", r.Nodes)
	}
	if vs, _ := s.Versioni(wf.ID); len(vs) != 3 || vs[0].Actor != "carol" {
		t.Fatalf("il ripristino è una versione nuova: %+v", vs)
	}
	if _, err := s.Versione(wf.ID, 9); err == nil {
		t.Fatal("versione inesistente")
	}

	exp, err := s.Export(wf.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range exp.Nodes {
		if n.ID != 0 {
			t.Fatalf("l'export non porta gli ID: %+v", n)
		}
	}
	b, _ := json.Marshal(exp)
	var in dto.WorkflowExport
	if err := json.Unmarshal(b, &in); err != nil {
		t.Fatal(err)
	}
	imp, err := s.Import(&in, "dave")
	if err != nil {
		t.Fatal(err)
	}
	if imp.ID == wf.ID || imp.Name != "uno" || len(imp.Nodes) != 2 || len(imp.Params) != 1 {
		t.Fatalf("import = %+v", imp)
	}
	in.Format = "altro"
	if _, err := s.Import(&in, ""); !errors.Is(err, ErrFormatoWorkflow) {
		t.Fatalf("formato sbagliato: %v", err)
	}
	if err := s.Delete(wf.ID); err != nil {
		t.Fatal(err)
	}
	var n int64
	s.db.Model(&model.WorkflowRevision{}).Where("workflow_id = ?", wf.ID).Count(&n)
	if n != 0 {
		t.Fatalf("versioni rimaste dopo la cancellazione: %d", n)
	}
}

func TestParametriTroppoGrandi(t *testing.T) {
	defs := []dto.WorkflowParam{{Name: "l", Type: ParamList}}
	lista := make([]any, MaxElementiLista)
	for i := range lista {
		lista[i] = fmt.Sprintf("%04d-%s", i, strings.Repeat("a", 300))
	}
	if _, err := RisolviParametri(defs, map[string]any{"l": lista}); err == nil {
		t.Fatal("oltre MaxParametriBytes va rifiutato")
	}
	if _, err := RisolviParametri(defs, map[string]any{"l": lista[:100]}); err != nil {
		t.Fatalf("sotto il tetto: %v", err)
	}
}
