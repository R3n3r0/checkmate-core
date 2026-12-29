package flow

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"

	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/model"
)

func TestRiferimentiNonDichiarati(t *testing.T) {
	s, _, _ := servizioParametri(t)
	_, err := s.Create(&dto.WorkflowCreateRequest{Name: "x",
		Nodes: []dto.NodeCreateDTO{{Key: "a", Name: "a", PluginID: "eco@so", Config: json.RawMessage(`{"target":"{{params.domain}}"}`)}}})
	var pe *ParametriError
	if !errors.As(err, &pe) || !strings.Contains(pe.Motivo, "domain") {
		t.Fatalf("err = %v", err)
	}
}

func TestRunConParametri(t *testing.T) {
	s, c, db := servizioParametri(t)
	wf := workflowParametrico(t, s)
	if len(wf.Params) != 3 {
		t.Fatalf("params = %v", wf.Params)
	}

	var pe *ParametriError
	if _, err := s.Run(context.Background(), wf.ID); !errors.As(err, &pe) {
		t.Fatalf("senza il parametro obbligatorio: err = %v", err)
	}
	var n int64
	db.Model(&model.WorkflowRun{}).Count(&n)
	if n != 0 {
		t.Fatal("un run con parametri sbagliati non deve partire")
	}

	ra, err := s.RunConParametri(context.Background(), wf.ID, map[string]any{"domain": "a.example"})
	if err != nil || ra.Status != model.RunSuccess {
		t.Fatalf("run a: %v %+v", err, ra)
	}
	if c.config[0] != `{"target":"a.example"}` {
		t.Fatalf("config = %s", c.config[0])
	}
	if !reflect.DeepEqual(ra.Params, map[string]any{"domain": "a.example"}) {
		t.Fatalf("params del run = %v", ra.Params)
	}
	rb, err := s.RunConParametri(context.Background(), wf.ID, map[string]any{"domain": "b.example", "extra": []any{"c.example"}})
	if err != nil || rb.Status != model.RunSuccess {
		t.Fatalf("run b: %v", err)
	}

	// Il run su b non risolve il finding di a.
	if got := aperti(t, db); got["a.example"] != "open" || got["b.example"] != "open" {
		t.Fatalf("finding = %v", got)
	}
	// Lo stato è per ambito: il secondo run sull'ambito di a conta 2, non 4
	// (a con "assenti" è un altro ambito).
	if _, err := s.RunConParametri(context.Background(), wf.ID, map[string]any{"domain": "a.example", "assenti": "si"}); err != nil {
		t.Fatal(err)
	}
	ra3, err := s.RunConParametri(context.Background(), wf.ID, map[string]any{"domain": "a.example"})
	if err != nil {
		t.Fatal(err)
	}
	if got := esitoNodo(t, ra3, wf.Nodes[0].ID).Output; !strings.Contains(string(got), `"out":2`) {
		t.Fatalf("stato: %s", got)
	}

	// Un valore vuoto non cambia l'ambito: è lo stesso run su b.
	_, err = s.RunConParametri(context.Background(), wf.ID, map[string]any{"domain": "b.example", "extra": []any{"c.example"}, "assenti": ""})
	if err != nil {
		t.Fatal(err)
	}
	if got := aperti(t, db); got["b.example"] != "open" {
		t.Fatalf("b va ancora aperto: %v", got)
	}

	// Asset scoperti: host dei finding e della porta di scoperta.
	var as []model.AssetMeta
	db.Order("host").Find(&as)
	host := []string{}
	for _, a := range as {
		host = append(host, a.Host+":"+a.Status)
		if a.FirstSeen == nil || a.LastSeen == nil || !strings.Contains(a.Source, "eco") {
			t.Fatalf("asset %+v", a)
		}
	}
	want := []string{"a.example:discovered", "b.example:discovered", "c.example:discovered", "www.a.example:discovered", "www.b.example:discovered"}
	if !reflect.DeepEqual(host, want) {
		t.Fatalf("asset = %v", host)
	}

	// Ripresa e lista dei run portano i valori.
	runs, _ := s.ListRuns(wf.ID)
	if len(runs) != 5 || runs[len(runs)-1].Params["domain"] != "a.example" {
		t.Fatalf("runs = %+v", runs)
	}
}

func TestRisoluzioneNelloStessoAmbito(t *testing.T) {
	s, _, db := servizioParametri(t)
	wf, err := s.Create(&dto.WorkflowCreateRequest{Name: "x",
		Params: []dto.WorkflowParam{{Name: "domain", Type: ParamString, Required: true}},
		Nodes: []dto.NodeCreateDTO{{Key: "a", Name: "Eco", PluginID: "eco@so",
			Config: json.RawMessage(`{"target":"{{params.domain}}"}`)}}})
	if err != nil {
		t.Fatal(err)
	}
	run := func(d string) {
		if _, err := s.RunConParametri(context.Background(), wf.ID, map[string]any{"domain": d}); err != nil {
			t.Fatal(err)
		}
	}
	run("a.example")
	// Lo stesso workflow cambia config: il finding non c'è più, ma solo un
	// run su a lo può dire.
	upd := &dto.WorkflowUpdateRequest{Name: "x", Params: []dto.WorkflowParam{{Name: "domain", Type: ParamString, Required: true}},
		Nodes: []dto.NodeCreateDTO{{ID: wf.Nodes[0].ID, Key: "a", Name: "Eco", PluginID: "eco@so",
			Config: json.RawMessage(`{"target":"{{params.domain}}","assenti":true}`)}}}
	if _, err := s.Update(wf.ID, upd); err != nil {
		t.Fatal(err)
	}
	run("b.example")
	if got := aperti(t, db); got["a.example"] != "open" {
		t.Fatalf("un run su b ha risolto a: %v", got)
	}
	run("a.example")
	if got := aperti(t, db); got["a.example"] != "resolved" {
		t.Fatalf("il run su a doveva risolverlo: %v", got)
	}
}
