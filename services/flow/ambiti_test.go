package flow

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"testing"

	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/model"
)

func TestAmbitoNormalizzato(t *testing.T) {
	uguali := [][2]map[string]any{
		{{"d": "A.Example."}, {"d": "a.example"}},
		{{"d": " a.example:8080 "}, {"d": "A.EXAMPLE.:8080"}},
		{{"u": "HTTPS://A.example:443"}, {"u": "https://a.example/"}},
		{{"u": "http://a.example:80/x"}, {"u": "http://A.example/x"}},
		{{"h": []any{"b.example", "A.example", "a.example"}}, {"h": []any{"a.example", "b.example"}}},
		{{"r": "10.0.0.0/24"}, {"r": "10.0.0.0/24"}},
	}
	for _, c := range uguali {
		if Ambito(nil, c[0]) != Ambito(nil, c[1]) {
			t.Errorf("%v e %v devono avere lo stesso ambito", c[0], c[1])
		}
	}
	diversi := [][2]map[string]any{
		{{"u": "https://a.example/Admin"}, {"u": "https://a.example/admin"}}, // il percorso conta
		{{"u": "https://a.example:8443/"}, {"u": "https://a.example/"}},
		{{"q": "Testo Libero"}, {"q": "testo libero"}},
	}
	for _, c := range diversi {
		if Ambito(nil, c[0]) == Ambito(nil, c[1]) {
			t.Errorf("%v e %v devono avere ambiti diversi", c[0], c[1])
		}
	}
	defs := []dto.WorkflowParam{{Name: "domain", Type: ParamString, Target: true}, {Name: "threads", Type: ParamString}}
	if Ambito(defs, map[string]any{"domain": "a.example", "threads": "10"}) != Ambito(defs, map[string]any{"domain": "a.example", "threads": "20"}) {
		t.Error("un parametro che non è Target non cambia l'ambito")
	}
	if Ambito(defs, map[string]any{"threads": "10"}) != "" {
		t.Error("senza valori Target l'ambito è vuoto")
	}
}

// ambitoV1 è l'ambito come lo calcolava la prima versione: lo sha256 dei
// valori così com'erano.
func ambitoV1(v map[string]any) string {
	b, _ := json.Marshal(v)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func TestRiallineaAmbiti(t *testing.T) {
	s, _, db := servizioParametri(t)
	wf := workflowParametrico(t, s)
	ctx := context.Background()
	// Due run dello stesso bersaglio scritto in due modi, con l'ambito della
	// prima versione: due ambiti, il finding del primo nel suo.
	a, err := s.RunConParametri(ctx, wf.ID, map[string]any{"domain": "A.example"})
	if err != nil {
		t.Fatal(err)
	}
	b, err := s.RunConParametri(ctx, wf.ID, map[string]any{"domain": "a.example", "extra": []any{"y", "x"}})
	if err != nil {
		t.Fatal(err)
	}
	vecchioA := ambitoV1(map[string]any{"domain": "A.example"})
	db.Model(&model.WorkflowRun{}).Where("id = ?", a.ID).UpdateColumn("scope", vecchioA)
	db.Model(&model.WorkflowRun{}).Where("id = ?", b.ID).UpdateColumn("scope", ambitoV1(map[string]any{"domain": "a.example", "extra": []any{"y", "x"}}))
	db.Model(&model.Finding{}).Where("1 = 1").UpdateColumn("scope", vecchioA)
	db.Create(&model.PluginState{WorkflowID: wf.ID, NodeID: wf.Nodes[0].ID, Scope: vecchioA, PluginID: "eco@so", State: "{}"})
	db.Model(&model.Workflow{}).Where("id = ?", wf.ID).UpdateColumn("scope_rev", "")

	if n, err := s.RiallineaTuttiGliAmbiti(); err != nil || n != 2 {
		t.Fatalf("riallineati %d run, %v", n, err)
	}
	if n, _ := s.RiallineaTuttiGliAmbiti(); n != 0 {
		t.Fatalf("il secondo giro non ha niente da fare: %d", n)
	}
	// Più di una pagina di run (500): il riallineamento va a pagine.
	molti := make([]model.WorkflowRun, 600)
	for i := range molti {
		molti[i] = model.WorkflowRun{WorkflowID: wf.ID, Status: model.RunSuccess, Params: `{"domain":"A.Example"}`, Scope: vecchioA}
	}
	if err := db.CreateInBatches(&molti, 100).Error; err != nil {
		t.Fatal(err)
	}
	if n, err := s.RiallineaAmbiti(wf.ID); err != nil || n != 600 {
		t.Fatalf("600 run da riallineare: %d, %v", n, err)
	}
	db.Where("id IN ?", func() []uint {
		ids := make([]uint, len(molti))
		for i := range molti {
			ids[i] = molti[i].ID
		}
		return ids
	}()).Delete(&model.WorkflowRun{})
	defs := []dto.WorkflowParam{{Name: "domain"}, {Name: "extra"}}
	conta := func(tab any, scope string) int64 {
		var n int64
		db.Model(tab).Where("workflow_id = ? AND scope = ?", wf.ID, scope).Count(&n)
		return n
	}
	nuovoA := Ambito(defs, map[string]any{"domain": "a.example"})
	if conta(&model.WorkflowRun{}, nuovoA) != 1 || conta(&model.Finding{}, vecchioA) != 0 ||
		conta(&model.Finding{}, nuovoA) == 0 || conta(&model.PluginState{}, nuovoA) != 1 {
		t.Fatal("run, finding e stato del vecchio ambito vanno nel nuovo")
	}

	// domain diventa Target: extra non separa più i due run.
	upd := &dto.WorkflowUpdateRequest{Name: "web esterno", Params: []dto.WorkflowParam{
		{Name: "domain", Type: ParamString, Required: true, Target: true},
		{Name: "extra", Type: ParamList},
		{Name: "assenti", Type: ParamString},
	}, Nodes: []dto.NodeCreateDTO{{ID: wf.Nodes[0].ID, Key: "a", Name: "Eco", PluginID: "eco@so",
		Config: json.RawMessage(`{"target":"{{params.domain}}","hosts":"{{params.extra}}","assenti":"{{params.assenti}}"}`)}}}
	if _, err := s.Update(wf.ID, upd); err != nil {
		t.Fatal(err)
	}
	if conta(&model.WorkflowRun{}, nuovoA) != 2 {
		t.Fatal("con domain Target i due run hanno lo stesso ambito")
	}
	// Uno stato che c'era già nel nuovo ambito resta l'unico.
	if conta(&model.PluginState{}, nuovoA) != 1 {
		t.Fatalf("stati nel nuovo ambito: %d", conta(&model.PluginState{}, nuovoA))
	}
}
