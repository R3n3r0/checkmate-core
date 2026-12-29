package main

import (
	"strings"
	"testing"

	"go-va-continous-scanner/plugincontract"
)

func TestDecisioniEFinding(t *testing.T) {
	s := prepara(t)
	out := esegui(t, map[string]any{"asset_mission": "*.prod.example.com=high", "min_decision": "track*"},
		map[string]any{"findings": plugincontract.FindingsData(ingresso)}, nil)
	fs := finding(t, out.Data["findings"])
	m := perChiave(fs)
	// CVE-2021-41773: active (ADP e KEV), automatable, total, missione high
	// dal pattern -> Act, critical, ransomware dal KEV.
	act, ok := m["web.prod.example.com|CVE-2021-41773"]
	if !ok || act.Kind != KindSSVC || act.Severity != plugincontract.SeverityCritical {
		t.Fatalf("Act mancante: %+v", fs)
	}
	if act.Evidence["decision"] != decAct || act.Evidence["ransomware"] != true || act.Evidence["mission_source"] != "asset_mission:*.prod.example.com" {
		t.Errorf("evidence Act: %v", act.Evidence)
	}
	if !strings.HasPrefix(act.Title, "SSVC Act: CVE-2021-41773") {
		t.Errorf("titolo: %q", act.Title)
	}
	if membri, _ := act.Evidence["members"].([]any); len(membri) != 1 || membri[0] != ingresso[2].Fingerprint() {
		t.Errorf("membri: %v", act.Evidence["members"])
	}
	// CVE-2024-6387: ADP poc, ma nel KEV -> active; no/total/medium -> Attend.
	att, ok := m["10.0.0.5|CVE-2024-6387"]
	if !ok || att.Evidence["decision"] != decAttend || att.Evidence["exploitation"] != esAttivo || att.Evidence["exploitation_source"] != "cisa-kev" {
		t.Fatalf("Attend: %+v", att)
	}
	if att.Severity != plugincontract.SeverityHigh || att.Port != 22 {
		t.Errorf("Attend: gravita' %s porta %d", att.Severity, att.Port)
	}
	// CVE-2023-0001: none/no/partial/high -> Track: sotto track*, nessun finding.
	if _, ok := m["web.prod.example.com|CVE-2023-0001"]; ok {
		t.Error("Track emesso sotto min_decision")
	}
	// Senza ADP: decisione none, nessun finding. L'ssvc altrui e' ignorato.
	if len(fs) != 2 {
		t.Errorf("attesi 2 finding ssvc, %d", len(fs))
	}
	dec := out.Data["decisions"].([]any)
	if len(dec) != 4 || dec[0].(map[string]any)["decision"] != decAct {
		t.Errorf("decisions: %v", dec)
	}
	somm := out.Data["summary"].(map[string]any)
	if somm["without_adp"] != 1 || somm["source_ok"] != true {
		t.Errorf("summary: %v", somm)
	}
	if _, ok := out.Data["unchecked"]; ok {
		t.Error("unchecked con fonti riuscite")
	}
	matched := finding(t, out.Data["matched"])
	if len(matched) != 2 || matched[0].Evidence["ssvc"] == nil {
		t.Errorf("matched: %+v", matched)
	}

	// Secondo run: tutto dalla cache, nessuna richiesta.
	prima := s.richieste.Load()
	esegui(t, map[string]any{}, map[string]any{"findings": plugincontract.FindingsData(ingresso)}, nil)
	if s.richieste.Load() != prima {
		t.Errorf("cache non usata: %d richieste in piu'", s.richieste.Load()-prima)
	}
}

func TestNonAbbassaLaGravita(t *testing.T) {
	prepara(t)
	in := []plugincontract.Finding{{Asset: "10.0.0.5", Kind: "cve", Key: "CVE-2024-6387", Severity: "critical", Title: "x"}}
	out := esegui(t, map[string]any{}, map[string]any{"findings": plugincontract.FindingsData(in)}, nil)
	fs := finding(t, out.Data["findings"])
	if len(fs) != 1 || fs[0].Severity != plugincontract.SeverityCritical || fs[0].Evidence["decision"] != decAttend {
		t.Fatalf("%+v", fs)
	}
}

func TestMissioneDallaPaginaAsset(t *testing.T) {
	prepara(t)
	in := []plugincontract.Finding{{Asset: "10.0.0.5", Kind: "cve", Key: "CVE-2024-6387", Severity: "high", Title: "x"}}
	meta := map[string]plugincontract.AssetMeta{"10.0.0.5": {Criticality: "critical"}}
	out := esegui(t, map[string]any{}, map[string]any{"findings": plugincontract.FindingsData(in)}, meta)
	fs := finding(t, out.Data["findings"])
	// active/no/total/high = Act.
	if len(fs) != 1 || fs[0].Evidence["decision"] != decAct || fs[0].Evidence["mission_source"] != "asset_meta:critical" {
		t.Fatalf("%+v", fs)
	}
	out = esegui(t, map[string]any{"use_asset_meta": false}, map[string]any{"findings": plugincontract.FindingsData(in)}, meta)
	if fs := finding(t, out.Data["findings"]); fs[0].Evidence["decision"] != decAttend {
		t.Errorf("use_asset_meta=false ignorato: %v", fs[0].Evidence)
	}
}
