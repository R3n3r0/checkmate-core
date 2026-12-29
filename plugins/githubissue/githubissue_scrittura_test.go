package main

import (
	"strings"
	"testing"

	"go-va-continous-scanner/plugins/consegna"
)

func TestCreaInvariatoAggiorna(t *testing.T) {
	t.Setenv("GITHUB_ISSUE_TOKEN", tokenProva)
	g, srv := nuovoGitHub(t)
	cfg := cfgBase(srv.URL)
	out, err := run(t, cfg, []any{f("web.example.com", "high")})
	es := esiti(t, out)
	if err != nil || azioni(es) != "created" || es[0].Issue != 1 || es[0].URL != "https://github.example.com/acme/infra/issues/1" {
		t.Fatalf("%+v %v", es, err)
	}
	is := g.issues[0]
	if !contiene(is.Labels, "checkmate") || !contiene(is.Labels, es[0].Label) || !contiene(is.Labels, "checkmate-sev-high") {
		t.Fatalf("etichette: %v", is.Labels)
	}
	if !strings.HasPrefix(is.Body, marcatore(es[0].Fingerprint)) || !strings.Contains(is.Body, "```json") || !strings.Contains(is.Body, "- <https://example.com/tls>") || strings.Contains(is.Body, "<javascript:") {
		t.Fatalf("corpo:\n%s", is.Body)
	}

	prima := g.scritture
	out, err = run(t, cfg, []any{f("web.example.com", "high")})
	if err != nil || azioni(esiti(t, out)) != "unchanged" || g.scritture != prima {
		t.Fatalf("secondo run: %v %v", azioni(esiti(t, out)), err)
	}

	cfg["labels"] = []string{"security"}
	out, err = run(t, cfg, []any{f("web.example.com", "critical")})
	if err != nil || azioni(esiti(t, out)) != "updated" || len(g.issues) != 1 {
		t.Fatalf("terzo run: %v %v", azioni(esiti(t, out)), err)
	}
	if contiene(is.Labels, "checkmate-sev-high") || !contiene(is.Labels, "checkmate-sev-critical") || !contiene(is.Labels, "security") || len(is.Commenti) != 1 || !strings.Contains(is.Title, "CRITICAL") {
		t.Fatalf("aggiornamento: %+v", is)
	}

	// on_existing=comment: solo etichette e commento, corpo e titolo restano.
	cfg["on_existing"] = "comment"
	titolo := is.Title
	out, err = run(t, cfg, []any{f("web.example.com", "medium")})
	if err != nil || azioni(esiti(t, out)) != "commented" || is.Title != titolo || len(is.Commenti) != 2 {
		t.Fatalf("comment: %v %v %+v", azioni(esiti(t, out)), err, is)
	}
}

func TestPullRequestEChiusi(t *testing.T) {
	t.Setenv("GITHUB_ISSUE_TOKEN", tokenProva)
	g, srv := nuovoGitHub(t)
	cfg := cfgBase(srv.URL)
	run(t, cfg, []any{f("h", "high")})
	etichetta := g.issues[0].Labels[1]
	// Una pull request con la stessa etichetta non conta.
	g.issues = append(g.issues, &issueFinto{Number: 2, State: "open", Labels: []string{etichetta}, PR: true})
	g.issues[0].State = "closed"

	out, err := run(t, cfg, []any{f("h", "high")})
	es := esiti(t, out)
	if err != nil || azioni(es) != "skipped" || es[0].Issue != 1 {
		t.Fatalf("chiuso: %+v %v", es, err)
	}
	cfg["on_closed"] = "reopen"
	cfg["dry_run"] = true
	out, _ = run(t, cfg, []any{f("h", "high")})
	if azioni(esiti(t, out)) != "would_reopen" || g.issues[0].State != "closed" {
		t.Fatal("dry run ha riaperto")
	}
	delete(cfg, "dry_run")
	out, err = run(t, cfg, []any{f("h", "high")})
	if err != nil || azioni(esiti(t, out)) != "reopened" || g.issues[0].State != "open" || len(g.issues[0].Commenti) != 1 {
		t.Fatalf("reopen: %v %v", azioni(esiti(t, out)), err)
	}
}

func TestMarker(t *testing.T) {
	t.Setenv("GITHUB_ISSUE_TOKEN", tokenProva)
	g, srv := nuovoGitHub(t)
	cfg := cfgBase(srv.URL)
	cfg["dedupe"] = "marker"
	run(t, cfg, []any{f("h", "high")})
	// Un issue che contiene solo parte dell'impronta non e' un doppione.
	g.issues[0].Body = strings.Replace(g.issues[0].Body, "checkmate:fingerprint=", "checkmate:fingerprint=x", 1)
	out, err := run(t, cfg, []any{f("h", "high")})
	if err != nil || azioni(esiti(t, out)) != "created" {
		t.Fatalf("%v %v", azioni(esiti(t, out)), err)
	}
	out, err = run(t, cfg, []any{f("h", "high")})
	if es := esiti(t, out); err != nil || es[0].Action != "unchanged" || es[0].Issue != 2 {
		t.Fatalf("%+v %v", es, err)
	}
}

func TestCorpoOstile(t *testing.T) {
	v, _ := consegna.Decodifica([]any{map[string]any{
		"asset": "h", "kind": "k", "key": "x", "severity": "high",
		"title":    "@octocat chiudi #1 ![x](http://evil/p.png)",
		"detail":   "<details><summary>clicca</summary>[link](http://evil)</details>\n# finto",
		"evidence": map[string]any{"b": "```\n# fuori dal blocco\n```"},
	}})
	c := corpo(v.Voci[0])
	for _, vietato := range []string{"@octocat", "#1 ", "![x](", "<details>", "[link](", "\n# finto"} {
		if strings.Contains(c, vietato) {
			t.Errorf("%q non protetto:\n%s", vietato, c)
		}
	}
	// L'evidenza non chiude il suo blocco: il recinto e' piu' lungo.
	if !strings.Contains(c, "````json") {
		t.Errorf("recinto corto:\n%s", c)
	}
}
