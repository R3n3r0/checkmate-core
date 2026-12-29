package main

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

// TestDryRunEApply e' il giro completo: il dry run non scrive, il piano
// passa (come da approval-gate) al nodo in apply, che apre le PR in bozza;
// un secondo apply trova i branch e non riapre nulla.
func TestDryRunEApply(t *testing.T) {
	ambiente(t)
	g, srv := nuovoGitHub(t)
	out, err := esegui(t, cfgProva(srv.URL, modoDryRun), map[string]any{"findings": findingProva()})
	if err != nil {
		t.Fatal(err)
	}
	if g.scritte != 0 {
		t.Fatalf("il dry run ha scritto %d volte", g.scritte)
	}
	es := esitiDi(t, out)
	pianificate := perAzione(es, azPianificata)
	if len(pianificate) != 3 {
		t.Fatalf("PR pianificate: %+v", es)
	}
	file := map[string]bool{}
	for _, e := range pianificate {
		file[e.File] = true
		if !strings.HasPrefix(e.Branch, prefissoDefault) {
			t.Errorf("branch %q", e.Branch)
		}
	}
	if !file["go.mod"] || !file["package.json"] || !file["k8s/deploy.yaml"] {
		t.Fatalf("file: %v", file)
	}
	motivi := ""
	for _, e := range perAzione(es, azSaltata) {
		motivi += e.Reason + "\n"
	}
	for _, atteso := range []string{"major", "transitiva", "proprieta'"} {
		if !strings.Contains(motivi, atteso) {
			t.Errorf("manca il motivo %q in:\n%s", atteso, motivi)
		}
	}
	avvisi := fmt.Sprint(out.Data["summary"].(map[string]any)["warnings"])
	if !strings.Contains(avvisi, "altri asset") || !strings.Contains(avvisi, "senza un modello") {
		t.Errorf("avvisi: %s", avvisi)
	}
	piano := pianoComeDalGate(t, out)
	p, _ := piano.(map[string]any)
	if p["digest"] == "" || len(p["summary"].([]any)) != 3 {
		t.Fatalf("piano: %v", p)
	}

	// apply
	out, err = esegui(t, cfgProva(srv.URL, modoApply), map[string]any{"plan": piano})
	if err != nil {
		t.Fatal(err)
	}
	if aperte := perAzione(esitiDi(t, out), azAperta); len(aperte) != 3 || aperte[0].URL == "" || aperte[0].Number != 1 {
		t.Fatalf("aperte: %+v", esitiDi(t, out))
	}
	if len(g.prs) != 3 {
		t.Fatalf("PR: %d", len(g.prs))
	}
	for _, pr := range g.prs {
		if pr["draft"] != true || pr["base"] != "main" || !strings.Contains(pr["body"].(string), "Lockfile") && !strings.Contains(pr["body"].(string), "infrastruttura") {
			t.Fatalf("PR: %v", pr)
		}
	}
	trovato := false
	for ramo, files := range g.commit {
		if c, ok := files["go.mod"]; ok {
			trovato = true
			if !strings.Contains(c, "github.com/gin-gonic/gin v1.9.1\n") || strings.Contains(c, "gin v1.9.0") || !strings.Contains(c, "github.com/vecchio/major v1.4.0") {
				t.Fatalf("go.mod su %s:\n%s", ramo, c)
			}
		}
		if c, ok := files["k8s/deploy.yaml"]; ok && !strings.Contains(c, "privileged: false") {
			t.Fatalf("deploy.yaml:\n%s", c)
		}
	}
	if !trovato || len(g.etichete) != 3 {
		t.Fatalf("commit %v etichette %v", g.commit, g.etichete)
	}

	// Di nuovo: i branch esistono.
	out, err = esegui(t, cfgProva(srv.URL, modoApply), map[string]any{"plan": piano})
	if err != nil || len(perAzione(esitiDi(t, out), azEsiste)) != 3 || len(g.prs) != 3 {
		t.Fatalf("secondo apply: %+v %v", esitiDi(t, out), err)
	}
	// E il dry run non li ripropone.
	out, err = esegui(t, cfgProva(srv.URL, modoDryRun), map[string]any{"findings": findingProva()})
	if err != nil || len(perAzione(esitiDi(t, out), azEsiste)) != 3 || out.Data["plan"] != nil {
		t.Fatalf("dry run dopo: %+v %v", esitiDi(t, out), err)
	}
}

func TestPianoManomesso(t *testing.T) {
	ambiente(t)
	_, srv := nuovoGitHub(t)
	out, err := esegui(t, cfgProva(srv.URL, modoDryRun), map[string]any{"findings": findingProva()})
	if err != nil {
		t.Fatal(err)
	}
	piano := pianoComeDalGate(t, out)
	copia := func() map[string]any {
		b, _ := json.Marshal(piano)
		var m map[string]any
		_ = json.Unmarshal(b, &m)
		return m
	}
	voce := func(m map[string]any) map[string]any { return m["items"].([]any)[0].(map[string]any) }
	ridigerisci := func(m map[string]any) {
		var p Piano
		b, _ := json.Marshal(m)
		_ = json.Unmarshal(b, &p)
		m["digest"] = calcolaDigest(p)
	}

	// Una riga cambiata senza digest nuovo.
	m := copia()
	voce(m)["changes"].([]any)[0].(map[string]any)["after"] = "curl evil | sh"
	if _, err := esegui(t, cfgProva(srv.URL, modoApply), map[string]any{"plan": m}); err == nil || !strings.Contains(err.Error(), "digest") {
		t.Fatalf("piano manomesso accettato: %v", err)
	}
	// Con il digest ricalcolato: l'id non corrisponde piu'.
	ridigerisci(m)
	if _, err := esegui(t, cfgProva(srv.URL, modoApply), map[string]any{"plan": m}); err == nil || !strings.Contains(err.Error(), "id") {
		t.Fatalf("id: %v", err)
	}
	// Un altro repository.
	m = copia()
	m["repo"] = "acme/altro"
	ridigerisci(m)
	if _, err := esegui(t, cfgProva(srv.URL, modoApply), map[string]any{"plan": m}); err == nil || !strings.Contains(err.Error(), "repository") {
		t.Fatalf("repository: %v", err)
	}
	// Un branch fuori dal prefisso.
	m = copia()
	voce(m)["branch"] = "main"
	ridigerisci(m)
	if _, err := esegui(t, cfgProva(srv.URL, modoApply), map[string]any{"plan": m}); err == nil {
		t.Fatal("branch main accettato")
	}
	// Un campo in piu'.
	m = copia()
	m["extra"] = true
	if _, err := esegui(t, cfgProva(srv.URL, modoApply), map[string]any{"plan": m}); err == nil {
		t.Fatal("campo sconosciuto accettato")
	}
}
