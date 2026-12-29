package main

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"go-va-continous-scanner/plugincontract"
)

// Davanti a un CAPTCHA/MFA dal vivo il crawler NON prova a risolverlo: emette
// il finding «serve-interazione-umana» e chiude quel ramo (non segue i link
// dietro il challenge).
func TestCaptchaEmetteAlertSenzaSoluzione(t *testing.T) {
	base := "https://c.example.com/"
	captcha := `<html><head><title>Verifica</title></head><body>
		<div class="g-recaptcha" data-sitekey="abc"></div>
		<script src="https://www.google.com/recaptcha/api.js"></script>
		<a href="/area-riservata">dietro il captcha</a>
		</body></html>`
	f := &navFinto{pagine: map[string]*reso{base: pagina(captcha)}}
	o := opzioniTest(t, base, map[string]any{"delay_ms": 0})
	c := nuovoCrawler(o, f, "")
	out := c.Visita(context.Background()).output(o.Itera)

	if len(c.interazioni) != 1 {
		t.Fatalf("atteso un finding, trovati %d", len(c.interazioni))
	}
	fnd := c.interazioni[0]
	if fnd.Kind != kindInterazioneUmana || fnd.Key != "captcha-recaptcha" {
		t.Fatalf("finding inatteso: kind=%q key=%q", fnd.Kind, fnd.Key)
	}
	if !fnd.Normalize() {
		t.Fatal("finding non valido (campi obbligatori)")
	}
	// Il ramo e' chiuso: il link dietro il captcha non viene seguito.
	if visitato(f, "https://c.example.com/area-riservata") {
		t.Error("i link dietro un CAPTCHA non vanno seguiti")
	}
	// In uscita i finding stanno sulla porta standard.
	findings, _ := out.Data[plugincontract.FindingsPort].([]any)
	if len(findings) != 1 {
		t.Fatalf("findings sulla porta standard: %v", out.Data[plugincontract.FindingsPort])
	}
	m, _ := findings[0].(map[string]any)
	if m["kind"] != kindInterazioneUmana {
		t.Fatalf("kind in uscita: %v", m["kind"])
	}
}

func TestRilevaChallenge(t *testing.T) {
	casi := []struct {
		html  string
		tipo  string
		forte bool
	}{
		// Widget di vendor: forti, potano il ramo.
		{`<div class="g-recaptcha"></div>`, "captcha-recaptcha", true},
		{`<script src="https://hcaptcha.com/1/api.js"></script>`, "captcha-hcaptcha", true},
		{`<div class="cf-turnstile"></div>`, "captcha-turnstile", true},
		// Marcatori deboli, ma con un contesto di input di autenticazione: deboli
		// (segnalano senza potare).
		{`<form><input autocomplete="one-time-code"><p>Inserisci il codice OTP</p></form>`, "mfa", false},
		{`<form><input type="text" name="captcha"></form>`, "captcha", false},
	}
	for _, cs := range casi {
		tipo, _, forte, ok := rilevaChallenge([]byte(cs.html))
		if !ok || tipo != cs.tipo || forte != cs.forte {
			t.Errorf("rilevaChallenge(%q) = (%q,forte=%v,%v), atteso (%q,forte=%v)", cs.html, tipo, forte, ok, cs.tipo, cs.forte)
		}
	}
	// Una pagina normale non e' un challenge.
	if _, _, _, ok := rilevaChallenge([]byte(`<html><body><h1>Benvenuto</h1><a href="/x">x</a></body></html>`)); ok {
		t.Error("una pagina normale non deve risultare un challenge")
	}
	// Parole di challenge in testo informativo/marketing, SENZA un campo di
	// input di autenticazione: non deve scattare (niente falsi positivi).
	if _, _, _, ok := rilevaChallenge([]byte(`<p>Attiva la verifica in due passaggi (two-factor) e il CAPTCHA per piu' sicurezza</p><a href="/x">x</a>`)); ok {
		t.Error("parole di challenge nel testo senza input auth non devono risultare un challenge")
	}
	if _, _, _, ok := rilevaChallenge(nil); ok {
		t.Error("HTML vuoto non e' un challenge")
	}
}

// Nessun valore di segreto del login finisce in un finding o nell'uscita.
func TestNessunSegretoNeiFinding(t *testing.T) {
	const bypass = "token-di-bypass-riservatissimo"
	base := "https://s2.example.com/"
	captcha := `<html><body><div class="h-captcha"></div></body></html>`
	f := &navFinto{pagine: map[string]*reso{base: pagina(captcha)}}
	o := opzioniTest(t, base, map[string]any{"delay_ms": 0})
	c := nuovoCrawler(o, f, "")
	c.login = &login{host: "s2.example.com", header: "X-Bypass", valore: bypass, segreti: []string{bypass}}
	out := c.Visita(context.Background()).output(o.Itera, bypass)
	b, _ := json.Marshal(out)
	if strings.Contains(string(b), bypass) {
		t.Fatal("un valore di segreto e' comparso nell'uscita")
	}
	if len(c.interazioni) == 0 {
		t.Fatal("atteso l'alert di interazione umana")
	}
}
