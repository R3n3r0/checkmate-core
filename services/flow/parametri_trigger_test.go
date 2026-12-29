package flow

import (
	"context"
	"encoding/json"
	"go-va-continous-scanner/services/identita"
	"reflect"
	"strings"
	"testing"
	"time"

	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/model"
)

func TestRipresaConParametri(t *testing.T) {
	s, c, db := servizioParametri(t)
	wf := workflowParametrico(t, s)
	r, err := s.RunConParametri(context.Background(), wf.ID, map[string]any{"domain": "a.example"})
	if err != nil {
		t.Fatal(err)
	}
	// Il run finisce fallito, come dopo un riavvio.
	db.Model(&model.WorkflowRun{}).Where("id = ?", r.ID).Updates(map[string]any{"status": model.RunFailed})
	db.Unscoped().Where("run_id = ?", r.ID).Delete(&model.NodeRun{})
	r2, err := s.Riprendi(context.Background(), r.ID)
	if err != nil {
		t.Fatal(err)
	}
	if r2.Params["domain"] != "a.example" || c.config[len(c.config)-1] != `{"target":"a.example"}` {
		t.Fatalf("la ripresa deve usare i valori del run ripreso: %v %s", r2.Params, c.config[len(c.config)-1])
	}
	var run model.WorkflowRun
	db.First(&run, r2.ID)
	if run.Scope != Ambito(nil, map[string]any{"domain": "a.example"}) {
		t.Fatalf("scope = %q", run.Scope)
	}
}

func TestTriggerConParametriEAsset(t *testing.T) {
	s, c, db := servizioParametri(t)
	wf := workflowParametrico(t, s)
	sc := NewScheduler(db, s)
	sc.AssetConcurrency = 1 // l'ordine dei run conta

	if _, err := sc.CreateTriggerCon(wf.ID, dto.TriggerCreateRequest{CronExpr: "@daily"}, identita.Identita{}); err == nil {
		t.Fatal("manca domain: il trigger va rifiutato")
	}
	if _, err := sc.CreateTriggerCon(wf.ID, dto.TriggerCreateRequest{CronExpr: "@daily",
		Assets: &dto.TriggerAssets{Param: "extra"}}, identita.Identita{}); err == nil {
		t.Fatal("un parametro lista non riceve un host")
	}
	if _, err := sc.CreateTriggerCon(wf.ID, dto.TriggerCreateRequest{CronExpr: "@daily",
		Params: map[string]any{"domain": "x"}, Assets: &dto.TriggerAssets{Param: "domain"}}, identita.Identita{}); err == nil {
		t.Fatal("domain lo dà l'asset")
	}

	tr, err := sc.CreateTriggerCon(wf.ID, dto.TriggerCreateRequest{CronExpr: "@daily", Params: map[string]any{"domain": "fisso.example"}}, identita.Identita{})
	if err != nil {
		t.Fatal(err)
	}
	if err := sc.Fire(tr.ID); err != nil {
		t.Fatal(err)
	}
	var run model.WorkflowRun
	db.Last(&run)
	if run.TriggerID == nil || *run.TriggerID != tr.ID || !strings.Contains(run.Params, "fisso.example") {
		t.Fatalf("run del trigger = %+v", run)
	}

	// Asset: solo i confermati col tag, dal più critico.
	ora := time.Now()
	for _, a := range []model.AssetMeta{
		{Host: "uno.example", Status: model.AssetConfirmed, Tags: ",web,", Criticality: "high", CriticalityRank: 3},
		{Host: "due.example", Status: model.AssetConfirmed, Tags: ",web,"},
		{Host: "scoperto.example", Status: model.AssetDiscovered, Tags: ",web,", LastSeen: &ora},
		{Host: "escluso.example", Status: model.AssetExcluded, Tags: ",web,"},
		{Host: "altro.example", Status: model.AssetConfirmed, Tags: ",db,"},
	} {
		if err := db.Create(&a).Error; err != nil {
			t.Fatal(err)
		}
	}
	ta, err := sc.CreateTriggerCon(wf.ID, dto.TriggerCreateRequest{CronExpr: "@daily",
		Assets: &dto.TriggerAssets{Param: "domain", Tag: "WEB"}}, identita.Identita{})
	if err != nil {
		t.Fatal(err)
	}
	resp := dto.ToTriggerResponse(ta)
	if resp.Assets == nil || resp.Assets.Tag != "web" {
		t.Fatalf("trigger = %+v", resp)
	}
	c.config = nil
	if err := sc.Fire(ta.ID); err != nil {
		t.Fatal(err)
	}
	want := []string{`{"target":"uno.example"}`, `{"target":"due.example"}`}
	if !reflect.DeepEqual(c.config, want) {
		t.Fatalf("config dei run = %v", c.config)
	}

	// Il workflow cambia e il trigger non va più bene: il tick non lancia
	// nulla e non si blocca.
	upd := &dto.WorkflowUpdateRequest{Name: "x", Params: []dto.WorkflowParam{
		{Name: "domain", Type: ParamString, Required: true}, {Name: "nuovo", Type: ParamString, Required: true}},
		Nodes: []dto.NodeCreateDTO{{Key: "a", Name: "Eco", PluginID: "eco@so", Config: json.RawMessage(`{"target":"{{params.domain}}"}`)}}}
	if _, err := s.Update(wf.ID, upd); err != nil {
		t.Fatal(err)
	}
	c.config = nil
	if err := sc.Fire(tr.ID); err != nil {
		t.Fatal(err)
	}
	if len(c.config) != 0 {
		t.Fatalf("run partito con parametri non più validi: %v", c.config)
	}
}
