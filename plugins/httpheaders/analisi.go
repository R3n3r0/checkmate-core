package main

import (
	"net/http"
	"net/url"
	"strings"

	"go-va-continous-scanner/plugincontract"
)

// Analisi e' cio' che serve a valutare una risposta, separato dalla richiesta
// per poterlo provare senza rete.
type Analisi struct {
	Asset     string
	Richiesta *url.URL
	Finale    *url.URL
	Status    int
	Header    http.Header
	Cookie    []*http.Cookie
}

// headerRiportati sono gli header copiati nel risultato.
var headerRiportati = []string{
	"Strict-Transport-Security", "Content-Security-Policy", "Content-Security-Policy-Report-Only",
	"X-Frame-Options", "X-Content-Type-Options", "Referrer-Policy", "Permissions-Policy",
	"Server", "X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version", "Location",
}

type costruttore func(chiave string, sev plugincontract.Severity, titolo, dettaglio string, ev map[string]any) plugincontract.Finding

// Valuta applica i controlli alla risposta.
func Valuta(a Analisi, res map[string]any, racc *raccolta) {
	h := a.Header
	visti := map[string]any{}
	for _, nome := range headerRiportati {
		if v := strings.Join(h.Values(nome), ", "); v != "" {
			visti[strings.ToLower(nome)] = tronca(v, maxValore)
		}
	}
	res["headers"] = visti

	nuovo := func(chiave string, sev plugincontract.Severity, titolo, dettaglio string, ev map[string]any) plugincontract.Finding {
		if ev == nil {
			ev = map[string]any{}
		}
		ev["final_url"] = Pulita(a.Finale)
		return plugincontract.Finding{
			Asset: a.Asset, Kind: kindHeader, Key: chiave, Severity: sev,
			Title: titolo, Detail: dettaglio, Evidence: ev,
			References: []string{"https://owasp.org/www-project-secure-headers/"},
		}
	}
	https := a.Finale != nil && a.Finale.Scheme == "https"

	// Redirect da http a https.
	if a.Richiesta.Scheme == "http" {
		passa := https
		if !passa && a.Status >= 300 && a.Status < 400 {
			// Redirect non seguito: si guarda dove porta.
			if loc, err := a.Finale.Parse(h.Get("Location")); err == nil && loc.Scheme == "https" {
				passa = true
			}
		}
		res["https_redirect"] = passa
		if passa {
			racc.ok("https-redirect", "La versione http rimanda a https")
		} else {
			racc.problema(nuovo("https-redirect", plugincontract.SeverityMedium,
				"La versione http non rimanda a https",
				"Il sito risponde in chiaro senza redirect verso https: credenziali e cookie possono viaggiare in chiaro. Aggiungere un redirect 301 verso https.",
				map[string]any{"status": a.Status}))
		}
	}

	// HSTS: ha senso solo su https (i browser lo ignorano in chiaro).
	if https {
		valutaHSTS(h.Get("Strict-Transport-Security"), racc, nuovo)
	}

	politiche := politicheCSP(h.Values("Content-Security-Policy"))
	valutaCSP(politiche, h.Get("Content-Security-Policy-Report-Only") != "", racc, nuovo)
	valutaFrame(h.Get("X-Frame-Options"), politiche, racc, nuovo)

	if v := strings.TrimSpace(h.Get("X-Content-Type-Options")); strings.EqualFold(v, "nosniff") {
		racc.ok("x-content-type-options", "nosniff")
	} else {
		titolo := "X-Content-Type-Options assente"
		if v != "" {
			titolo = "X-Content-Type-Options diverso da nosniff"
		}
		racc.problema(nuovo("x-content-type-options", plugincontract.SeverityLow, titolo,
			"Senza nosniff il browser puo' interpretare una risposta come un tipo diverso da quello dichiarato (MIME sniffing). Impostare X-Content-Type-Options: nosniff.",
			map[string]any{"value": tronca(v, maxValore)}))
	}

	valutaReferrer(h.Get("Referrer-Policy"), racc, nuovo)

	if h.Get("Permissions-Policy") != "" {
		racc.ok("permissions-policy", "presente")
	} else {
		racc.problema(nuovo("permissions-policy", plugincontract.SeverityInfo, "Permissions-Policy assente",
			"Permissions-Policy limita le funzioni del browser (fotocamera, geolocalizzazione...) disponibili alla pagina e ai frame incorporati.", nil))
	}

	valutaCookie(a.Cookie, https, racc, nuovo)
	valutaVersioni(h, racc, nuovo)
}
