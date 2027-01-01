package main

import (
	"bufio"
	"context"
	"encoding/json"
	"os"
	"regexp"
	"strings"
	"testing"

	"go-va-continous-scanner/plugincontract"
)

func fixture() []plugincontract.Finding {
	return []plugincontract.Finding{
		{Asset: "https://web.example.com", Kind: "http-header", Key: "strict-transport-security", Severity: "medium", Title: "HSTS"},
		{Asset: "https://web.example.com", Kind: "http-header", Key: "x-content-type-options", Severity: "low", Title: "nosniff"},
		{Asset: "10.0.0.5", Kind: "cve", Key: "CVE-2024-6387", Severity: "high", Title: "regreSSHion", Evidence: map[string]any{"kev": true}},
		{Asset: "10.0.0.5", Kind: "cve", Key: "CVE-2023-1", Severity: "high", Title: "altra"},
		{Asset: "10.0.0.5", Kind: "cve", Key: "CVE-2023-2", Severity: "medium", Title: "altra ancora"},
		{Asset: "10.0.0.5", Kind: "open-port", Key: "tcp/22", Severity: "info", Title: "ssh"},
		{Asset: "10.0.0.5", Kind: "strano", Key: "x", Severity: "low", Title: "senza voce"},
		{Asset: "10.0.0.5", Kind: "correlation", Key: "kev-exposed/10.0.0.5/22", Severity: "critical", Title: "derivato"},
	}
}

func esegui(t *testing.T, cfg string) plugincontract.Output {
	t.Helper()
	out, err := remediation{}.Execute(context.Background(), plugincontract.Input{
		Config: json.RawMessage(cfg), Data: map[string]any{"findings": plugincontract.FindingsData(fixture())},
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestPiano(t *testing.T) {
	out := esegui(t, `{}`)
	if _, ok := out.Data["findings"]; ok {
		t.Fatal("remediation-advisor non deve emettere finding")
	}
	plan := out.Data["plan"].(map[string]any)
	pr := plan["by_priority"].([]any)
	ids := []string{}
	for _, a := range pr {
		m := a.(map[string]any)
		ids = append(ids, m["group"].(string)+":"+m["id"].(string))
	}
	// Quick win (HSTS, sforzo basso e impatto medio) prima; poi i major
	// (cve-kev e cve, sforzo medio e impatto alto): la KEV ha una voce sua e,
	// a parità di impatto, va prima.
	atteso := []string{"quick-win:hsts", "major:cve-kev", "major:cve", "fill-in:http-header"}
	if strings.Join(ids, ",") != strings.Join(atteso, ",") {
		t.Fatalf("ordine del piano: %v, atteso %v", ids, atteso)
	}
	// Le due CVE senza KEV stanno in una sola azione per l'asset.
	if n := pr[2].(map[string]any)["finding_count"]; n != 2 {
		t.Fatalf("azione cve: %v finding", n)
	}
	if len(plan["without_kb"].([]any)) != 1 || plan["below_min_severity"] != 1 {
		t.Fatalf("senza voce / sotto soglia: %v %v", plan["without_kb"], plan["below_min_severity"])
	}
	rep := out.Data["report"].(string)
	if !strings.Contains(rep, "Quick win") || !strings.Contains(rep, "Attivare HSTS") || !strings.Contains(rep, "Senza voce") {
		t.Fatalf("report: %s", rep)
	}
	byAsset := plan["by_asset"].([]any)
	if byAsset[0].(map[string]any)["asset"] != "10.0.0.5" {
		t.Fatalf("l'asset con l'impatto più alto va primo: %v", byAsset[0])
	}
}

func TestVoceUtente(t *testing.T) {
	out := esegui(t, `{"kb":[{"id":"hsts","kind":"http-header","key":["strict-transport-security"],"title":"HSTS a modo nostro","steps":["passo"],"effort":"high"}]}`)
	pr := out.Data["plan"].(map[string]any)["by_priority"].([]any)
	for _, a := range pr {
		m := a.(map[string]any)
		if m["id"] == "hsts" && (m["title"] != "HSTS a modo nostro" || m["group"] != "planned") {
			t.Fatalf("voce utente non applicata: %v", m)
		}
	}
	for _, c := range []string{`{"kb":[{"id":"x","kind":"a","title":"t","steps":["s"],"effort":"enorme"}]}`, `{"min_severity":"x"}`} {
		if _, err := leggiConfig(json.RawMessage(c)); err == nil {
			t.Errorf("accettata: %s", c)
		}
	}
}

// Ogni kind del catalogo ha almeno una voce generica.
func TestCoperturaKB(t *testing.T) {
	kb, err := caricaKB()
	if err != nil {
		t.Fatal(err)
	}
	generica := map[string]bool{}
	for _, v := range kb {
		if len(v.Key) == 0 && !v.EvidenceKEV {
			generica[v.Kind] = true
		}
	}
	// Scheda monolingua (repo privato) o varianti localizzate del sito docs
	// bilingue (open-core). Si preferisce l'italiano perché i marcatori di
	// sezione qui sotto ("## Catalogo dei kind") sono nella lingua d'origine.
	var fh *os.File
	for _, suf := range []string{".md", ".it.md", ".en.md"} {
		if f, err := os.Open("../../docs/plugin-dev/03-findings" + suf); err == nil {
			fh = f
			break
		}
	}
	if fh == nil {
		t.Fatal("docs/plugin-dev/03-findings.md non trovato")
	}
	defer fh.Close()
	riga := regexp.MustCompile("^\\| `([a-z0-9-]+)` \\|")
	derivati := map[string]bool{"risk": true, "correlation": true, "compliance": true, "sla-breach": true, "root-cause": true}
	sc := bufio.NewScanner(fh)
	dentro, n := false, 0
	for sc.Scan() {
		l := sc.Text()
		if l == "## Catalogo dei kind" {
			dentro = true
			continue
		}
		if dentro && strings.HasPrefix(l, "## ") {
			break
		}
		if s := riga.FindStringSubmatch(l); dentro && s != nil && !derivati[s[1]] {
			n++
			if !generica[s[1]] {
				t.Errorf("kind %q senza voce generica", s[1])
			}
		}
	}
	if n < 15 {
		t.Fatalf("catalogo non letto: %d", n)
	}
}
