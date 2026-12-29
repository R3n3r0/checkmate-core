package flow

import (
	"errors"
	"go-va-continous-scanner/services/identita"
	"go-va-continous-scanner/services/policy"
	"sort"
	"testing"

	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/services/runctx"
)

func assetConfermati(t *testing.T, s *Service, host ...string) {
	t.Helper()
	for _, h := range host {
		if err := s.db.Create(&model.AssetMeta{Host: h, Status: model.AssetConfirmed, Tags: ",web,"}).Error; err != nil {
			t.Fatal(err)
		}
	}
}

func TestTriggerSugliAssetATurno(t *testing.T) {
	s, c, db := servizioParametri(t)
	wf := workflowParametrico(t, s)
	sc := NewScheduler(db, s)
	sc.MaxAssetsPerFire = 1
	assetConfermati(t, s, "a.example", "b.example")
	autore := identita.DiAPIKey(3, "ci")
	tr, err := sc.CreateTriggerCon(wf.ID, dto.TriggerCreateRequest{CronExpr: "@daily",
		Assets: &dto.TriggerAssets{Param: "domain", Tag: "web"}}, autore)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"a.example", "b.example", "a.example"} {
		c.config = nil
		if err := sc.Fire(tr.ID); err != nil {
			t.Fatal(err)
		}
		if len(c.config) != 1 || c.config[0] != `{"target":"`+want+`"}` {
			t.Fatalf("atteso un run su %s, config = %v", want, c.config)
		}
	}
	// Il run porta l'origine del trigger sugli asset e chi l'ha creato.
	var ultimo model.WorkflowRun
	if err := db.Order("id desc").First(&ultimo).Error; err != nil {
		t.Fatal(err)
	}
	if l, ok := leggiLancio(ultimo.Lancio); !ok || l.Origine != policy.OrigineAssetTrigger || l.Soggetto.Tipo != policy.SoggettoTrigger ||
		len(l.Richiedenti) != 1 || l.Richiedenti[0] != autore {
		t.Fatalf("lancio del trigger sugli asset %q: %+v", ultimo.Lancio, l)
	}
	if err := sc.DeleteTrigger(tr.ID); err != nil {
		t.Fatal(err)
	}
	var n int64
	db.Model(&model.TriggerAssetRun{}).Where("trigger_id = ?", tr.ID).Count(&n)
	if n != 0 {
		t.Fatalf("turni degli asset rimasti dopo la cancellazione: %d", n)
	}
}

func TestTurnoFraIstanze(t *testing.T) {
	s, c, db := servizioParametri(t)
	wf := workflowParametrico(t, s)
	uno, due := NewScheduler(db, s), NewScheduler(db, s)
	tr, err := uno.CreateTriggerCon(wf.ID, dto.TriggerCreateRequest{CronExpr: "@daily", Params: map[string]any{"domain": "x.example"}}, identita.Identita{})
	if err != nil {
		t.Fatal(err)
	}
	// La seconda istanza vede il trigger creato dalla prima.
	if due.Scheduled() != 0 {
		t.Fatal("trigger pianificato prima della sincronizzazione")
	}
	due.Sincronizza()
	due.Sincronizza() // idempotente: una voce sola
	if due.Scheduled() != 1 {
		t.Fatalf("pianificati = %d", due.Scheduled())
	}

	var trig model.Trigger
	db.First(&trig, tr.ID)
	// Mentre la prima tiene il turno, lo scatto della seconda salta.
	rilascia := uno.prendiTurno(&trig, false)
	if rilascia == nil {
		t.Fatal("il primo turno deve riuscire")
	}
	c.config = nil
	due.fire(tr.ID, wf.ID, false)
	if len(c.config) != 0 {
		t.Fatalf("due istanze sullo stesso scatto: %v", c.config)
	}
	rilascia()
	// Lo stesso scatto, appena finito, non riparte sull'altra istanza
	// (orologi un po' diversi); "esegui adesso" sì.
	due.fire(tr.ID, wf.ID, false)
	if len(c.config) != 0 {
		t.Fatalf("scatto ripetuto: %v", c.config)
	}
	if err := due.Fire(tr.ID); err != nil {
		t.Fatal(err)
	}
	if len(c.config) != 1 {
		t.Fatalf("Fire deve eseguire: %v", c.config)
	}

	// Cancellato sulla prima, sparisce dal cron della seconda.
	if err := uno.DeleteTrigger(tr.ID); err != nil {
		t.Fatal(err)
	}
	due.Sincronizza()
	if due.Scheduled() != 0 {
		t.Fatalf("trigger cancellato ancora pianificato: %d", due.Scheduled())
	}
}

func TestRunSuAsset(t *testing.T) {
	s, c, db := servizioParametri(t)
	wf := workflowParametrico(t, s)
	sc := NewScheduler(db, s)
	sc.AssetConcurrency = 2
	assetConfermati(t, s, "a.example", "b.example", "c.example")
	db.Create(&model.AssetMeta{Host: "fuori.example", Status: model.AssetExcluded, Tags: ",web,"})

	if _, err := sc.RunSuAsset(wf.ID, nil, nil, runctx.Lancio{}); err == nil {
		t.Fatal("senza selettore va rifiutato")
	}
	var pe *ParametriError
	if _, err := sc.RunSuAsset(wf.ID, map[string]any{"ignoto": "x"}, &dto.TriggerAssets{Param: "domain"}, runctx.Lancio{}); !errors.As(err, &pe) {
		t.Fatalf("parametro sconosciuto: %v", err)
	}
	resp, err := sc.RunSuAsset(wf.ID, nil, &dto.TriggerAssets{Param: "domain", Tag: "web"}, runctx.Lancio{})
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Hosts) != 3 || resp.Skipped != 0 {
		t.Fatalf("resp = %+v", resp)
	}
	sc.Attendi()
	got := append([]string(nil), c.config...)
	sort.Strings(got)
	want := []string{`{"target":"a.example"}`, `{"target":"b.example"}`, `{"target":"c.example"}`}
	if len(got) != 3 || got[0] != want[0] || got[1] != want[1] || got[2] != want[2] {
		t.Fatalf("config = %v", got)
	}
	var runs []model.WorkflowRun
	db.Where("workflow_id = ?", wf.ID).Find(&runs)
	for _, r := range runs {
		if r.TriggerID != nil {
			t.Fatalf("un run a mano non ha trigger: %+v", r)
		}
	}
	if sc.StopSuAsset(wf.ID) {
		t.Fatal("niente da fermare dopo la fine")
	}
}

func TestNonParte(t *testing.T) {
	s, _, db := servizioParametri(t)
	wf := workflowParametrico(t, s)
	sc := NewScheduler(db, s)
	assetConfermati(t, s, "a.example")
	if m := sc.nonParte(nil, wf.ID, "a.example"); m != "" {
		t.Fatalf("deve partire: %s", m)
	}
	db.Model(&model.AssetMeta{}).Where("host = ?", "a.example").Update("status", model.AssetExcluded)
	if m := sc.nonParte(nil, wf.ID, "a.example"); m == "" {
		t.Fatal("un asset escluso non parte")
	}
	db.Model(&model.AssetMeta{}).Where("host = ?", "a.example").Update("status", model.AssetConfirmed)
	db.Model(&model.Workflow{}).Where("id = ?", wf.ID).Update("enabled", false)
	if m := sc.nonParte(nil, wf.ID, "a.example"); m == "" {
		t.Fatal("un workflow disabilitato non parte")
	}
	db.Model(&model.Workflow{}).Where("id = ?", wf.ID).Update("enabled", true)
	assente := uint(999)
	if m := sc.nonParte(&assente, wf.ID, "a.example"); m == "" {
		t.Fatal("un trigger cancellato non parte")
	}
}
