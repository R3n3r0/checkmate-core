package main

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"go-va-continous-scanner/plugincontract"
)

func init() {
	adesso = func() time.Time { return time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC) }
}

var (
	telnet = plugincontract.Finding{Asset: "10.0.0.5", Kind: "open-port", Key: "tcp/23", Severity: "high", Title: "Telnet", Port: 23}
	ssh    = plugincontract.Finding{Asset: "10.0.0.5", Kind: "open-port", Key: "tcp/22", Severity: "info", Title: "SSH", Port: 22}
	hsts   = plugincontract.Finding{Asset: "https://lab.example.com", Kind: "http-header", Key: "strict-transport-security", Severity: "medium", Title: "HSTS"}
	cve    = plugincontract.Finding{Asset: "10.0.0.5", Kind: "cve", Key: "CVE-2024-6387", Severity: "high", Title: "regreSSHion"}
)

const regole = `{"rules":[
  {"match":{"asset":"*.example.com","kind":"http-header"},"action":"suppress","reason":"ambiente di laboratorio","expires":"2026-12-31","owner":"team-web"},
  {"match":{"key":"tcp/23"},"action":"suppress","reason":"vecchia eccezione","expires":"2026-06-14","owner":"ops"},
  {"match":{"kind":"cve","key":"CVE-2024-6387"},"action":"set_severity","severity":"critical","reason":"esposto su Internet"},
  {"match":{"asset":"10.0.0.5"},"action":"tag","tags":["pci"],"reason":"perimetro PCI"}
]}`

func esegui(t *testing.T, cfg string, fs ...plugincontract.Finding) plugincontract.Output {
	t.Helper()
	out, err := findingFilter{}.Execute(context.Background(), plugincontract.Input{
		Config: json.RawMessage(cfg), Data: map[string]any{"findings": plugincontract.FindingsData(fs)},
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestFiltro(t *testing.T) {
	out := esegui(t, regole, telnet, ssh, hsts, cve)
	if _, ok := out.Data["findings"]; ok {
		t.Fatal("la lista filtrata non deve uscire sulla porta findings")
	}
	kept := out.Data["kept"].([]any)
	if len(kept) != 3 {
		t.Fatalf("tenuti: %d", len(kept))
	}
	sopp := out.Data["suppressed"].([]any)
	if len(sopp) != 1 || sopp[0].(map[string]any)["suppressed_reason"] != "ambiente di laboratorio" {
		t.Fatalf("soppressi: %v", sopp)
	}
	// La regola su telnet è scaduta il giorno prima: telnet resta, la regola è riportata.
	scad := out.Data["expired_rules"].([]any)
	if len(scad) != 1 || scad[0].(map[string]any)["would_match"] != 1 || scad[0].(map[string]any)["owner"] != "ops" {
		t.Fatalf("scadute: %v", scad)
	}
	for _, el := range kept {
		m := el.(map[string]any)
		ev, _ := m["evidence"].(map[string]any)
		switch m["key"] {
		case "CVE-2024-6387":
			if m["severity"] != "critical" || ev["original_severity"] != "high" {
				t.Fatalf("set_severity: %v", m)
			}
		case "tcp/23":
			if tags := ev["tags"].([]string); len(tags) != 1 || tags[0] != "pci" {
				t.Fatalf("tag: %v", ev)
			}
		}
	}
	// Il finding originale non è stato modificato.
	if cve.Severity != "high" || cve.Evidence != nil {
		t.Fatal("finding in ingresso modificato")
	}
}

func TestScadenzaInclusa(t *testing.T) {
	cfg := `{"rules":[{"match":{"key":"tcp/23"},"action":"suppress","reason":"x","expires":"2026-06-15"}]}`
	out := esegui(t, cfg, telnet)
	if len(out.Data["kept"].([]any)) != 0 {
		t.Fatal("una regola vale fino al giorno di scadenza compreso")
	}
	if _, ok := out.Data["expired_rules"]; ok {
		t.Fatal("expired_rules deve mancare se nessuna regola è scaduta")
	}
}

func TestConfigRifiutate(t *testing.T) {
	for _, c := range []string{
		`{"rules":[{"match":{"key":"x"},"action":"suppress","reason":"r"}]}`,                        // senza scadenza
		`{"rules":[{"match":{"key":"x"},"action":"suppress","expires":"2027-01-01"}]}`,              // senza motivo
		`{"rules":[{"match":{},"action":"tag","tags":["a"],"reason":"r"}]}`,                         // match vuoto
		`{"rules":[{"match":{"key":"x"},"action":"delete","reason":"r"}]}`,                          // azione ignota
		`{"rules":[{"match":{"key":"x"},"action":"set_severity","reason":"r"}]}`,                    // senza gravità
		`{"rules":[{"match":{"key":"x"},"action":"suppress","reason":"r","expires":"31/12/2026"}]}`, // data
	} {
		if _, err := leggiConfig(json.RawMessage(c)); err == nil {
			t.Errorf("accettata: %s", c)
		}
	}
}

func TestRegoleDallaPorta(t *testing.T) {
	pkg := plugincontract.Finding{Asset: "app01", Kind: "package-vuln", Key: "Red Hat/openssl/CVE-2024-2222", Severity: "high", Title: "openssl"}
	vex := []any{map[string]any{
		"match":  map[string]any{"asset": "app01", "kind": "package-vuln", "key": "*/openssl/CVE-2024-2222"},
		"action": "suppress", "reason": "VEX del vendor: non affetto", "expires": "2026-12-31", "owner": "csaf-advisory",
	}}
	out, err := findingFilter{}.Execute(context.Background(), plugincontract.Input{
		Config: json.RawMessage(`{}`),
		Data:   map[string]any{"findings": plugincontract.FindingsData([]plugincontract.Finding{pkg, ssh}), "rules": vex},
	})
	if err != nil {
		t.Fatal(err)
	}
	if n := len(out.Data["kept"].([]any)); n != 1 {
		t.Fatalf("tenuti %d, atteso 1 (il pacchetto soppresso dalla regola VEX)", n)
	}
	// La regola dalla porta passa la stessa validazione: senza scadenza no.
	delete(vex[0].(map[string]any), "expires")
	if _, err := (findingFilter{}).Execute(context.Background(), plugincontract.Input{
		Config: json.RawMessage(`{}`),
		Data:   map[string]any{"findings": plugincontract.FindingsData([]plugincontract.Finding{pkg}), "rules": vex},
	}); err == nil {
		t.Fatal("regola suppress senza scadenza accettata dalla porta")
	}
}
