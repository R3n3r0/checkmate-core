package main

import (
	"net/http"
	"strings"
	"testing"
)

func TestFileCambiatoDopoIlPiano(t *testing.T) {
	ambiente(t)
	g, srv := nuovoGitHub(t)
	out, err := esegui(t, cfgProva(srv.URL, modoDryRun), map[string]any{"findings": findingProva()})
	if err != nil {
		t.Fatal(err)
	}
	piano := pianoComeDalGate(t, out)
	g.mu.Lock()
	g.file["go.mod"] = strings.Replace(goModProva, "v1.9.0", "v1.9.2", 1)
	g.mu.Unlock()
	out, err = esegui(t, cfgProva(srv.URL, modoApply), map[string]any{"plan": piano})
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range esitiDi(t, out) {
		if e.File == "go.mod" && (e.Action != azSaltata || !strings.Contains(e.Reason, "cambiato")) {
			t.Fatalf("go.mod: %+v", e)
		}
	}
	if len(g.prs) != 2 {
		t.Fatalf("PR: %d", len(g.prs))
	}
}

func TestApplyRegole(t *testing.T) {
	ambiente(t)
	_, srv := nuovoGitHub(t)
	out, err := esegui(t, cfgProva(srv.URL, modoDryRun), map[string]any{"findings": findingProva()})
	if err != nil {
		t.Fatal(err)
	}
	piano := pianoComeDalGate(t, out)
	if _, err := esegui(t, cfgProva(srv.URL, modoApply), map[string]any{"findings": findingProva(), "plan": piano}); err == nil {
		t.Fatal("apply con i finding accettato")
	}
	if _, err := esegui(t, cfgProva(srv.URL, modoApply), map[string]any{}); err == nil {
		t.Fatal("apply senza piano accettato")
	}
	if _, err := esegui(t, cfgProva(srv.URL, modoDryRun), map[string]any{"plan": piano}); err == nil {
		t.Fatal("dry run con il piano accettato")
	}
	t.Setenv(EnvRepoAmmessi, "")
	if _, err := esegui(t, cfgProva(srv.URL, modoApply), map[string]any{"plan": piano}); err == nil || !strings.Contains(err.Error(), EnvRepoAmmessi) {
		t.Fatalf("apply senza lista dei repository: %v", err)
	}
	t.Setenv(EnvRepoAmmessi, "acme/altro")
	if _, err := esegui(t, cfgProva(srv.URL, modoApply), map[string]any{"plan": piano}); err == nil {
		t.Fatal("repository fuori lista accettato")
	}
}

func TestMaxPR(t *testing.T) {
	ambiente(t)
	_, srv := nuovoGitHub(t)
	cfg := cfgProva(srv.URL, modoDryRun)
	cfg["max_prs"] = 1
	out, err := esegui(t, cfg, map[string]any{"findings": findingProva()})
	if err != nil {
		t.Fatal(err)
	}
	es := esitiDi(t, out)
	if len(perAzione(es, azPianificata)) != 1 {
		t.Fatalf("%+v", es)
	}
	oltre := 0
	for _, e := range perAzione(es, azSaltata) {
		if strings.Contains(e.Reason, "max_prs") {
			oltre++
		}
	}
	if oltre != 2 {
		t.Fatalf("oltre max_prs: %d", oltre)
	}
}

func TestTokenMaiNegliErrori(t *testing.T) {
	ambiente(t)
	g, srv := nuovoGitHub(t)
	g.rispondi = func(w http.ResponseWriter, r *http.Request) bool {
		w.WriteHeader(http.StatusInternalServerError)
		w.Write([]byte(`{"message":"errore interno con ` + r.Header.Get("Authorization") + `"}`))
		return true
	}
	cfg := cfgProva(srv.URL, modoDryRun)
	cfg["retries"] = 0
	_, err := esegui(t, cfg, map[string]any{"findings": findingProva()})
	if err == nil {
		t.Fatal("errore atteso")
	}
	if strings.Contains(err.Error(), tokenProva) {
		t.Fatalf("token nell'errore: %v", err)
	}
}

func TestCorpoOstile(t *testing.T) {
	v := VocePiano{Tipo: tipoBump, File: "package.json", Pacchetto: "x`](javascript:alert(1))", Ecosistema: "npm", Da: "1.0.0", A: "1.0.1 @everyone",
		Vulnerabilita: []string{"GHSA-1", "<img src=x>"}, Modifiche: []Modifica{{Riga: 1, Prima: "```", Dopo: "````"}}}
	c := corpoPR(v)
	if strings.Contains(c, "](javascript:") || strings.Contains(c, "- <img") || strings.Contains(c, "@everyone") {
		t.Fatalf("corpo:\n%s", c)
	}
	if !strings.Contains(c, "https://osv.dev/vulnerability/GHSA-1") {
		t.Fatalf("link OSV mancante:\n%s", c)
	}
}
