package main

import (
	"net/http"
	"slices"
	"strings"
	"testing"

	"go-va-continous-scanner/plugincontract"
)

func TestDizionario(t *testing.T) {
	if len(Dizionario) < 300 {
		t.Fatalf("dizionario di %d voci", len(Dizionario))
	}
	perCat := map[string]int{}
	for _, v := range Dizionario {
		perCat[v.Categoria]++
	}
	for _, c := range Categorie {
		if perCat[c] == 0 {
			t.Errorf("categoria %s senza voci", c)
		}
	}
	for _, riga := range []string{"vcs /assoluta", "nessuna .env", "vcs ../su", "vcs a//b", "vcs http://x/"} {
		if _, err := LeggiDizionario(riga); err == nil {
			t.Errorf("%q accettata", riga)
		}
	}
	if _, err := LeggiDizionario("vcs .git/\nvcs .git/"); err == nil {
		t.Error("voce ripetuta accettata")
	}
}

func TestTrovaNascosti(t *testing.T) {
	srv := avvia(t, nascosto())
	out := esegui(t, map[string]any{"url": srv.URL, "concurrency": 8, "words": []string{"about"}}, map[string]any{"known": []any{
		map[string]any{"url": srv.URL + "/about/"}, srv.URL + "/",
	}})
	f := perChiave(t, out)
	attese := map[string]plugincontract.Severity{
		"/admin/":     plugincontract.SeverityLow,
		"/.env":       plugincontract.SeverityMedium,
		"/backup.zip": plugincontract.SeverityMedium,
		"/.git/":      plugincontract.SeverityInfo,
		"/api/":       plugincontract.SeverityInfo,
		"/uploads/":   plugincontract.SeverityMedium,
		"/dashboard":  plugincontract.SeverityInfo,
		"/debug/":     plugincontract.SeverityLow,
	}
	for k, sev := range attese {
		got, ok := f[k]
		if !ok {
			t.Errorf("manca %s; trovati %v", k, chiavi(f))
			continue
		}
		if got["severity"] != string(sev) {
			t.Errorf("%s: gravità %v, attesa %s", k, got["severity"], sev)
		}
	}
	if len(f) != len(attese) {
		t.Errorf("finding %v, attesi %d", chiavi(f), len(attese))
	}
	if ev := f["/uploads/"]["evidence"].(map[string]any); ev["outcome"] != "listing" {
		t.Errorf("uploads: %v", ev)
	}
	if ev := f["/admin/"]["evidence"].(map[string]any); ev["title"] != "Pannello di amministrazione" {
		t.Errorf("admin: %v", ev)
	}
	if ev := f["/dashboard"]["evidence"].(map[string]any); ev["location"] != srv.URL+"/login" {
		// La query della Location si toglie: puo' contenere token.
		t.Errorf("dashboard: %v", ev)
	}
	// /about e' noto: nella tabella, ma non un finding ne' nelle urls.
	trovati := out.Data["found"].([]any)
	noto := false
	for _, v := range trovati {
		m := v.(map[string]any)
		if m["path"] == "/about" {
			noto = m["known"] == true
		}
	}
	if !noto {
		t.Error("/about doveva risultare noto")
	}
	robots := false
	for _, u := range out.Data["urls"].([]any) {
		if strings.HasSuffix(u.(string), "/about") {
			t.Error("/about nelle urls")
		}
		robots = robots || strings.HasSuffix(u.(string), "/robots.txt")
	}
	// robots.txt e' public: nelle urls, ma non un finding.
	if !robots {
		t.Error("manca /robots.txt nelle urls")
	}
	r := risultato(out)
	if r["warning"] != nil || r["blocked"] != nil {
		t.Errorf("risultato: %v", r)
	}
	if r["requests"].(float64) < float64(len(Dizionario)) {
		t.Errorf("richieste %v per %d voci", r["requests"], len(Dizionario))
	}
}

// Un sito che risponde 200 a tutto con una pagina che ripete il percorso:
// conta solo cio' che e' diverso.
func TestSoft404(t *testing.T) {
	s := &sito{
		risorse: map[string]risorsa{"/.env": {corpo: "DB_PASSWORD=hunter2\nAPP_KEY=abc\nMAIL=x\n"}},
		fallback: func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(200)
			_, _ = w.Write([]byte("<html><body><h1>Pagina non trovata</h1><p>Il percorso " + r.URL.Path + " non esiste su questo sito, torna alla home.</p></body></html>"))
		},
	}
	srv := avvia(t, s)
	out := esegui(t, map[string]any{"url": srv.URL, "wordlist": "none", "words": []string{"admin/", ".env", "backup.zip", "un-nome-molto-lungo-che-non-esiste.php"}}, nil)
	f := perChiave(t, out)
	if got := chiavi(f); !slices.Equal(got, []string{"/.env"}) {
		t.Fatalf("trovati %v, atteso solo /.env", got)
	}
}

// Tutto rimanda al login: un redirect uguale alla baseline non conta.
func TestRedirectCatchAll(t *testing.T) {
	s := &sito{
		risorse: map[string]risorsa{"/segreto/": {status: 403}},
		fallback: func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "/login?next="+r.URL.Path, http.StatusFound)
		},
	}
	srv := avvia(t, s)
	out := esegui(t, map[string]any{"url": srv.URL, "wordlist": "none", "words": []string{"admin", "segreto/", "config.php"}}, nil)
	if got := chiavi(perChiave(t, out)); !slices.Equal(got, []string{"/segreto/"}) {
		t.Fatalf("trovati %v", got)
	}
}
