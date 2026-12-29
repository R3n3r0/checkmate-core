package main

import (
	"strings"

	"go-va-continous-scanner/plugincontract"
)

// politicaCSP e' una policy CSP: direttiva -> sorgenti, in minuscolo.
type politicaCSP map[string][]string

func politicheCSP(valori []string) []politicaCSP {
	var out []politicaCSP
	for _, valore := range valori {
		// Piu' policy nello stesso header sono separate da virgola.
		for _, testo := range strings.Split(valore, ",") {
			p := politicaCSP{}
			for _, dir := range strings.Split(testo, ";") {
				campi := strings.Fields(strings.ToLower(dir))
				if len(campi) == 0 {
					continue
				}
				if _, gia := p[campi[0]]; !gia { // la prima occorrenza vince
					p[campi[0]] = campi[1:]
				}
			}
			if len(p) > 0 {
				out = append(out, p)
			}
		}
	}
	return out
}

// sorgentiScript ritorna le sorgenti che governano gli script: script-src o, in
// mancanza, default-src. Il secondo valore e' false se nessuna delle due c'e'.
func (p politicaCSP) sorgentiScript() ([]string, bool) {
	if s, ok := p["script-src"]; ok {
		return s, true
	}
	s, ok := p["default-src"]
	return s, ok
}

func valutaCSP(politiche []politicaCSP, soloReport bool, racc *raccolta, nuovo costruttore) {
	const chiave = "content-security-policy"
	if len(politiche) == 0 {
		dettaglio := "Senza CSP il browser esegue qualunque script iniettato nella pagina (XSS). Definire almeno script-src e object-src."
		if soloReport {
			dettaglio += " C'e' solo Content-Security-Policy-Report-Only, che segnala ma non blocca."
		}
		racc.problema(nuovo(chiave, plugincontract.SeverityMedium, "Content-Security-Policy assente", dettaglio, nil))
		return
	}
	// Il browser applica tutte le policy: uno script passa solo se le supera
	// tutte. Basta quindi che UNA policy vieti unsafe-inline perche' sia vietato.
	limitaScript, inline, eval := false, true, true
	for _, p := range politiche {
		s, ok := p.sorgentiScript()
		if !ok {
			continue
		}
		limitaScript = true
		haInline, haEval, haNonce := false, false, false
		for _, v := range s {
			switch {
			case v == "'unsafe-inline'":
				haInline = true
			case v == "'unsafe-eval'":
				haEval = true
			case strings.HasPrefix(v, "'nonce-"), strings.HasPrefix(v, "'sha256-"), strings.HasPrefix(v, "'sha384-"), strings.HasPrefix(v, "'sha512-"), v == "'strict-dynamic'":
				haNonce = true
			}
		}
		// Con un nonce o un hash i browser moderni ignorano unsafe-inline.
		if !haInline || haNonce {
			inline = false
		}
		if !haEval {
			eval = false
		}
	}
	if !limitaScript {
		racc.problema(nuovo(chiave, plugincontract.SeverityLow, "Content-Security-Policy non limita gli script",
			"La policy non ha ne' script-src ne' default-src: non protegge dall'esecuzione di script iniettati.", nil))
		return
	}
	var deboli []string
	if inline {
		deboli = append(deboli, "'unsafe-inline'")
	}
	if eval {
		deboli = append(deboli, "'unsafe-eval'")
	}
	if len(deboli) > 0 {
		racc.problema(nuovo(chiave, plugincontract.SeverityMedium,
			"Content-Security-Policy ammette "+strings.Join(deboli, " e ")+" negli script",
			"unsafe-inline e unsafe-eval annullano gran parte della protezione dalle XSS. Usare nonce o hash al posto di unsafe-inline ed eliminare eval.",
			map[string]any{"unsafe": deboli}))
		return
	}
	racc.ok(chiave, "script limitati senza unsafe-inline/unsafe-eval")
}

func valutaFrame(xfo string, politiche []politicaCSP, racc *raccolta, nuovo costruttore) {
	const chiave = "x-frame-options"
	for _, p := range politiche {
		if _, ok := p["frame-ancestors"]; ok {
			racc.ok(chiave, "CSP frame-ancestors presente")
			return
		}
	}
	v := strings.ToUpper(strings.TrimSpace(xfo))
	if v == "DENY" || v == "SAMEORIGIN" {
		racc.ok(chiave, v)
		return
	}
	if v == "" {
		racc.problema(nuovo(chiave, plugincontract.SeverityMedium, "Protezione dal clickjacking assente",
			"Ne' X-Frame-Options ne' CSP frame-ancestors: la pagina puo' essere incorniciata da un sito terzo (clickjacking). Impostare frame-ancestors 'self' o X-Frame-Options: DENY.", nil))
		return
	}
	racc.problema(nuovo(chiave, plugincontract.SeverityLow, "X-Frame-Options con valore non valido",
		"Sono validi solo DENY e SAMEORIGIN (ALLOW-FROM non e' piu' supportato): i browser ignorano l'header. Usare CSP frame-ancestors.",
		map[string]any{"value": tronca(xfo, maxValore)}))
}
