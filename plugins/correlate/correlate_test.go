package main

import (
	"context"
	"encoding/json"
	"testing"

	"go-va-continous-scanner/plugincontract"
)

func f(asset, kind, key, sev string, port int, ev map[string]any) plugincontract.Finding {
	return plugincontract.Finding{Asset: asset, Kind: kind, Key: key, Severity: plugincontract.Severity(sev),
		Title: kind + " " + key, Port: port, Protocol: "tcp", Evidence: ev}
}

func fixture() []plugincontract.Finding {
	return []plugincontract.Finding{
		// 10.0.0.5: SSH aperto con CVE in KEV, Redis aperto senza autenticazione.
		f("10.0.0.5", "open-port", "tcp/22", "info", 22, nil),
		f("10.0.0.5", "service-banner", "tcp/22", "info", 22, nil),
		f("10.0.0.5", "cve", "CVE-2024-6387", "high", 22, map[string]any{"kev": true}),
		f("10.0.0.5", "open-port", "tcp/6379", "info", 6379, nil),
		f("10.0.0.5", "db-exposure", "redis/6379", "critical", 6379, nil),
		// web: certificato scaduto e HSTS mancante (asset in forme diverse).
		{Asset: "web.example.com", Kind: "tls-certificate", Key: "expiry", Severity: "high", Title: "scaduto"},
		{Asset: "https://web.example.com", Kind: "http-header", Key: "strict-transport-security", Severity: "medium", Title: "HSTS"},
		// La stessa CVE su tre asset.
		f("10.0.0.6", "cve", "CVE-2024-6387", "high", 22, nil),
		f("10.0.0.7", "cve", "CVE-2024-6387", "high", 22, nil),
		// Dominio falsificabile.
		{Asset: "example.com", Kind: "dns-mail", Key: "spf", Severity: "medium", Title: "SPF assente"},
		{Asset: "example.com", Kind: "dns-mail", Key: "dmarc", Severity: "medium", Title: "DMARC assente"},
	}
}

func esegui(t *testing.T, cfg string, fs []plugincontract.Finding) plugincontract.Output {
	t.Helper()
	out, err := correlate{}.Execute(context.Background(), plugincontract.Input{
		Config: json.RawMessage(cfg), Data: map[string]any{"findings": plugincontract.FindingsData(fs)},
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func perKey(out plugincontract.Output) map[string]map[string]any {
	m := map[string]map[string]any{}
	for _, el := range out.Data["findings"].([]any) {
		x := el.(map[string]any)
		m[x["key"].(string)] = x
	}
	return m
}

func chiavi(m map[string]map[string]any) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}

func TestRegoleIncluse(t *testing.T) {
	rs, err := caricaIncluse()
	if err != nil {
		t.Fatal(err)
	}
	if len(rs) < 6 {
		t.Fatalf("attese almeno 6 regole incluse, %d", len(rs))
	}
	out := esegui(t, `{}`, fixture())
	got := perKey(out)
	attesi := map[string]string{
		"service-stack/10.0.0.5/22":            "high",
		"kev-exposed/10.0.0.5/22":              "critical",
		"admin-exposed-vulnerable/10.0.0.5/22": "critical",
		"db-exposed-unauth/10.0.0.5/6379":      "critical",
		"tls-expired-no-hsts/web.example.com":  "high",
		"mail-spoofing/example.com":            "high",
		"cve-spread/CVE-2024-6387":             "high",
	}
	for k, sev := range attesi {
		x, ok := got[k]
		if !ok {
			t.Errorf("manca %s; ottenuti %v", k, chiavi(got))
			continue
		}
		if x["severity"] != sev || x["kind"] != "correlation" {
			t.Errorf("%s: gravità %v, attesa %s", k, x["severity"], sev)
		}
	}
	// Membri e innalzamento in evidence.
	kev := got["kev-exposed/10.0.0.5/22"]["evidence"].(map[string]any)
	if kev["base_severity"] != "high" || kev["raised"] != true || kev["member_count"] != 2 {
		t.Fatalf("evidence kev-exposed: %v", kev)
	}
	membri := kev["members"].([]string)
	if len(membri) != 2 || membri[0] > membri[1] {
		t.Fatalf("membri: %v", membri)
	}
	spread := got["cve-spread/CVE-2024-6387"]
	if spread["asset"] != "CVE-2024-6387" || spread["evidence"].(map[string]any)["asset_count"] != 3 {
		t.Fatalf("cve-spread: %v", spread)
	}
	// service-banner da solo, senza un finding di gravità almeno low, non fa una issue.
	if _, ok := got["service-stack/10.0.0.5/6379"]; !ok {
		t.Error("redis: porta + db-exposure dovrebbe fare service-stack")
	}
}
