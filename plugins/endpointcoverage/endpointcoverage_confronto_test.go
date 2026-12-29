package main

import (
	"encoding/json"
	"strings"
	"testing"

	"go-va-continous-scanner/plugincontract"
)

// --- confronto ---

func TestCopertura(t *testing.T) {
	fissaOra(t)
	f := nuovaFonte(t)
	f.macchine = macchineTest()
	f.limita.Store(1) // il primo GET riceve 429 con Retry-After 0
	out := esegui(t, cfgBase(`,"exclude":["printer-*"]`), map[string]any{"discovered": scopertiTest()})
	k := chiavi(out)
	attesi := map[string]string{
		"10.0.0.12|edr/stale":       "medium",
		"10.0.0.13|edr/missing":     "medium",
		"10.0.0.14|edr/av-disabled": "high",
		"10.0.0.16|edr/missing":     "medium",
	}
	for key, sev := range attesi {
		if k[key] != sev {
			t.Errorf("%s: gravita' %q, attesa %s (finding %v)", key, k[key], sev, k)
		}
	}
	if len(k) != len(attesi) {
		t.Errorf("finding %v", k)
	}
	if _, ok := k["10.0.0.11|edr/stale"]; ok {
		t.Error("ws01 ha due dispositivi: vale il piu' recente, non quello stantio")
	}
	incerti := out.Data["uncertain"].([]any)
	if len(incerti) != 2 {
		t.Fatalf("incerti attesi WEB (due domini) e 10.0.0.50 (solo IP): %v", incerti)
	}
	coperti := out.Data["covered"].([]any)
	if len(coperti) != 1 || coperti[0].(map[string]any)["host"] != "10.0.0.11" {
		t.Fatalf("coperti %v", coperti)
	}
	if len(out.Data["uncovered"].([]any)) != 4 {
		t.Fatalf("scoperti %v", out.Data["uncovered"])
	}
	res := out.Data["result"].(map[string]any)
	if res["hosts"] != 7 {
		t.Fatalf("la stampante esclusa non va contata: %v", res["hosts"])
	}
}

func TestSoloIPScoperti(t *testing.T) {
	fissaOra(t)
	f := nuovaFonte(t)
	f.macchine = macchineTest()
	out := esegui(t, cfgBase(`,"ip_only_uncovered":true`), map[string]any{"discovered": []any{"10.0.0.50", "10.0.0.11"}})
	k := chiavi(out)
	if k["10.0.0.50|edr/missing"] == "" || len(k) != 1 {
		t.Fatalf("finding %v", k)
	}
}

func TestComputerDiAD(t *testing.T) {
	fissaOra(t)
	f := nuovaFonte(t)
	f.macchine = macchineTest()
	computer := []any{
		map[string]any{"host": "ws01.corp.example", "name": "WS01", "dns_hostname": "ws01.corp.example", "enabled": true, "stale": false},
		map[string]any{"host": "old.corp.example", "name": "OLD", "enabled": true, "stale": true},
		map[string]any{"host": "fs02.corp.example", "name": "FS02", "enabled": true, "stale": false, "os": "Windows Server 2019"},
	}
	out := esegui(t, cfgBase(`,"expected_inputs":2`), map[string]any{"discovered": scopertiTest()[:1], "computers": computer})
	k := chiavi(out)
	if k["fs02.corp.example|edr/missing"] == "" {
		t.Fatalf("fs02 senza EDR: %v", k)
	}
	if _, ok := k["old.corp.example|edr/missing"]; ok {
		t.Fatal("computer stantio valutato")
	}
	// ws01 da smb-audit (10.0.0.11) e da AD sono la stessa macchina.
	if res := out.Data["result"].(map[string]any); res["hosts"] != 2 {
		t.Fatalf("host %v", res["hosts"])
	}

	// Con un solo ingresso arrivato su due attesi: niente findings.
	out = esegui(t, cfgBase(`,"expected_inputs":2`), map[string]any{"computers": computer})
	if _, ok := out.Data[plugincontract.FindingsPort]; ok {
		t.Fatal("findings con un ingresso mancante")
	}
}

func TestNextLinkAltroHost(t *testing.T) {
	fissaOra(t)
	f := nuovaFonte(t)
	f.macchine = macchineTest()
	f.altroHost = true
	out := esegui(t, cfgBase(""), map[string]any{"discovered": scopertiTest()})
	if _, ok := out.Data[plugincontract.FindingsPort]; ok {
		t.Fatal("findings con la paginazione interrotta")
	}
	if _, ok := out.Data["uncovered"]; ok {
		t.Fatal("uncovered con la paginazione interrotta")
	}
	res := out.Data["result"].(map[string]any)
	if res["complete"] != false {
		t.Fatal("result non segnala l'incompletezza")
	}
}

func TestCredenzialiRifiutate(t *testing.T) {
	f := nuovaFonte(t)
	f.rifiuta = true
	out := esegui(t, cfgBase(""), map[string]any{"discovered": scopertiTest()})
	if _, ok := out.Data[plugincontract.FindingsPort]; ok {
		t.Fatal("findings senza fonte")
	}
	b, _ := json.Marshal(out.Data["result"])
	if !strings.Contains(string(b), "AADSTS7000215") {
		t.Fatalf("errore senza il codice AADSTS: %s", b)
	}
}

func TestIntune(t *testing.T) {
	fissaOra(t)
	f := nuovaFonte(t)
	f.macchine = macchineTest()
	f.dispositivi = []map[string]any{
		{"id": "i1", "deviceName": "WS01", "complianceState": "compliant", "lastSyncDateTime": quando(1), "operatingSystem": "Windows"},
		{"id": "i2", "deviceName": "ws02", "complianceState": "noncompliant", "lastSyncDateTime": quando(2), "operatingSystem": "Windows"},
		{"id": "i3", "deviceName": "srv01", "complianceState": "compliant", "lastSyncDateTime": quando(60), "operatingSystem": "Windows"},
	}
	cfg := json.RawMessage(`{"providers":["defender","intune"],"tenant_id":"contoso.onmicrosoft.com","client_id":"00000000-0000-0000-0000-000000000000","client_secret_env":"ENTRA_SECRET","require_mdm":true}`)
	out := esegui(t, cfg, map[string]any{"discovered": scopertiTest()[:4]})
	k := chiavi(out)
	for key, sev := range map[string]string{
		"10.0.0.12|mdm/noncompliant": "medium",
		"10.0.0.14|mdm/stale":        "low",
		"10.0.0.13|mdm/missing":      "low",
	} {
		if k[key] != sev {
			t.Errorf("%s: %q (finding %v)", key, k[key], k)
		}
	}
	if _, ok := k["10.0.0.11|mdm/missing"]; ok {
		t.Error("WS01 e' in Intune con il nome breve")
	}
}
