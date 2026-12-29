package main

import (
	"strconv"
	"strings"
	"testing"

	"go-va-continous-scanner/plugincontract"
)

// --- test dei controlli di rete ---------------------------------------------

// TestControlloFuoriAllowlistRifiutato: se il modello sceglie un controllo che
// non è nell'allowlist, nessuna connessione parte e l'esito è "non eseguito".
func TestControlloFuoriAllowlistRifiutato(t *testing.T) {
	bersaglio := &contatore{}
	target := serverHTTP(t, bersaglio, nil)
	ant := &contatore{}
	srv := fintoAnthropic(t, ant, `{"verifiche":[{"i":0,"controllo":"exec","impatto":"rce","passi":"lancia un comando"}]}`)
	t.Setenv("ANTHROPIC_BASE_URL", srv.URL)
	t.Setenv("ANTHROPIC_API_KEY", "k")

	fs := []plugincontract.Finding{{Asset: target.URL, Kind: "http-header", Key: "strict-transport-security", Severity: "medium", Title: "HSTS assente"}}
	out, err := esegui(t, `{"provider":"anthropic"}`, fs)
	if err != nil {
		t.Fatal(err)
	}
	if bersaglio.colpi() != 0 {
		t.Fatalf("un controllo fuori allowlist NON deve toccare la rete: %d richieste al bersaglio", bersaglio.colpi())
	}
	ev := evidenza(findingEmessi(t, out)[0])
	if ev["esito"] != esitoNonEseg || ev["eseguito"] != false || ev["confermato"] != false {
		t.Fatalf("controllo fuori allowlist non rifiutato: %v", ev)
	}
	if !strings.Contains(ev["motivo"].(string), "allowlist") {
		t.Fatalf("motivo del rifiuto inatteso: %v", ev["motivo"])
	}
}

// TestBersaglioSoloAsset: anche se il modello indica un altro host, la verifica
// colpisce solo l'asset del finding.
func TestBersaglioSoloAsset(t *testing.T) {
	bersaglio := &contatore{}
	target := serverHTTP(t, bersaglio, nil) // senza HSTS: header debole
	evil := &contatore{}
	cattivo := serverHTTP(t, evil, nil)
	ant := &contatore{}
	// Il modello prova a dirottare il bersaglio con campi extra, ignorati.
	input := `{"verifiche":[{"i":0,"controllo":"header","header":"strict-transport-security","bersaglio":"` + cattivo.URL + `","url":"` + cattivo.URL + `","host":"evil.invalid","impatto":"x","passi":"y"}]}`
	srv := fintoAnthropic(t, ant, input)
	t.Setenv("ANTHROPIC_BASE_URL", srv.URL)
	t.Setenv("ANTHROPIC_API_KEY", "k")

	fs := []plugincontract.Finding{{Asset: target.URL, Kind: "http-header", Key: "strict-transport-security", Severity: "medium", Title: "HSTS"}}
	out, err := esegui(t, `{"provider":"anthropic"}`, fs)
	if err != nil {
		t.Fatal(err)
	}
	if evil.colpi() != 0 {
		t.Fatalf("il bersaglio scelto dal modello è stato contattato: %d richieste", evil.colpi())
	}
	if bersaglio.colpi() != 1 {
		t.Fatalf("l'asset del finding doveva ricevere 1 richiesta, ne ha ricevute %d", bersaglio.colpi())
	}
	ev := evidenza(findingEmessi(t, out)[0])
	if ev["confermato"] != true { // HSTS assente = debole = confermato
		t.Fatalf("header debole non confermato: %v", ev)
	}
	if b, _ := ev["bersaglio"].(string); !strings.HasPrefix(b, target.URL) {
		t.Fatalf("bersaglio non è l'asset del finding: %v", b)
	}
}

// TestX11EspostoERifiutato: un setup X11 accettato dà ESPOSTO/confermato, uno
// rifiutato no.
func TestX11EspostoERifiutato(t *testing.T) {
	prova := func(esito byte, vuoiConfermato bool) map[string]any {
		display := ascoltaX11(t, esito, "autorizzazione richiesta")
		ant := &contatore{}
		input := `{"verifiche":[{"i":0,"controllo":"x11","x11_display":` + strconv.Itoa(display) + `,"impatto":"desktop esposto","passi":"connection setup"}]}`
		srv := fintoAnthropic(t, ant, input)
		t.Setenv("ANTHROPIC_BASE_URL", srv.URL)
		t.Setenv("ANTHROPIC_API_KEY", "k")
		fs := []plugincontract.Finding{{Asset: "127.0.0.1", Kind: "remote-access", Key: "x11/service", Severity: "high", Title: "X11"}}
		out, err := esegui(t, `{"provider":"anthropic","per_x11":[`+strconv.Itoa(display)+`]}`, fs)
		if err != nil {
			t.Fatal(err)
		}
		ev := evidenza(findingEmessi(t, out)[0])
		if ev["confermato"] != vuoiConfermato {
			t.Fatalf("esito X11 %d: confermato=%v, atteso %v (%v)", esito, ev["confermato"], vuoiConfermato, ev["prova"])
		}
		return ev
	}
	ev := prova(1, true) // accettata = accesso non autenticato = ESPOSTO
	pr := ev["prova"].(map[string]any)
	if g, _ := pr["giudizio"].(string); !strings.Contains(g, "ESPOSTO") {
		t.Fatalf("X11 accettata non marcata ESPOSTO: %v", pr)
	}
	prova(0, false) // rifiutata = serve auth = NON esposto
}

// TestReflectedMarcatoreBenigno: il controllo reflected invia solo un nonce
// alfanumerico (mai codice o script) e conferma se rieccheggiato.
func TestReflectedMarcatoreBenigno(t *testing.T) {
	reg := &contatore{}
	target := serverHTTP(t, reg, nil) // rieco di pocverify
	ant := &contatore{}
	srv := fintoAnthropic(t, ant, `{"verifiche":[{"i":0,"controllo":"reflected","impatto":"iniezione","passi":"marcatore"}]}`)
	t.Setenv("ANTHROPIC_BASE_URL", srv.URL)
	t.Setenv("ANTHROPIC_API_KEY", "k")

	fs := []plugincontract.Finding{{Asset: target.URL, Kind: "web-vuln", Key: "reflected", Severity: "medium", Title: "riflessione"}}
	out, err := esegui(t, `{"provider":"anthropic"}`, fs)
	if err != nil {
		t.Fatal(err)
	}
	reg.mu.Lock()
	q := reg.query
	reg.mu.Unlock()
	val, _ := url_query(q, "pocverify")
	if !strings.HasPrefix(val, "pocverify") {
		t.Fatalf("marcatore inatteso: %q", val)
	}
	// Il marcatore non contiene nulla di eseguibile.
	for _, brutto := range []string{"<", ">", "script", "'", "\"", ";", "(", ")"} {
		if strings.Contains(val, brutto) {
			t.Fatalf("il marcatore contiene un carattere non benigno %q: %q", brutto, val)
		}
	}
	ev := evidenza(findingEmessi(t, out)[0])
	if ev["confermato"] != true {
		t.Fatalf("il marcatore rieccheggiato doveva confermare: %v", ev["prova"])
	}
}
