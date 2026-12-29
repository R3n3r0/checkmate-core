package main

import (
	"context"
	"net/http"
	"strings"

	"go-va-continous-scanner/plugincontract"
)

// --- CORS -----------------------------------------------------------------

// cors manda due GET alla base: una con un'Origin estranea, una con Origin
// "null" (quella dei documenti sandbox e dei file locali).
func (s *scanner) cors(ctx context.Context, asset string) []Esito {
	dest := s.destinazione("", false)
	r, err := s.richiedi(ctx, http.MethodGet, dest, map[string]string{"Origin": origineSonda})
	if err != nil {
		return []Esito{errore(keyCORSRiflessa, err), errore(keyCORSWildcard, err), errore(keyCORSNull, err)}
	}
	rn, errNull := s.richiedi(ctx, http.MethodGet, dest, map[string]string{"Origin": "null"})
	out := ValutaCORS(asset, r)
	if errNull != nil {
		return append(out, errore(keyCORSNull, errNull))
	}
	return append(out, ValutaCORSNull(asset, rn))
}

func intestazioniCORS(r *Risposta) (origine string, credenziali bool, ev map[string]any) {
	origine = strings.TrimSpace(r.Header.Get("Access-Control-Allow-Origin"))
	credenziali = strings.EqualFold(strings.TrimSpace(r.Header.Get("Access-Control-Allow-Credentials")), "true")
	ev = map[string]any{
		"status":            r.Status,
		"allow_origin":      tronca(origine, maxLunghezzaVoce),
		"allow_credentials": credenziali,
	}
	return origine, credenziali, ev
}

// ValutaCORS esamina la risposta alla GET con l'Origin estranea: l'origine
// riflessa e la wildcard con credenziali.
func ValutaCORS(asset string, r *Risposta) []Esito {
	origine, cred, ev := intestazioniCORS(r)
	ev["origin_sent"] = origineSonda
	rifl := Esito{Controllo: keyCORSRiflessa, Status: r.Status, Stato: "ok"}
	wild := Esito{Controllo: keyCORSWildcard, Status: r.Status, Stato: "ok"}
	switch {
	case origine == origineSonda:
		rifl.Stato = "found"
		sev := plugincontract.SeverityMedium
		dettaglio := "Il server rimanda come Access-Control-Allow-Origin qualunque Origin riceva: ogni sito puo' leggere le risposte di questa URL dal browser di un visitatore. Ammettere solo un elenco fisso di origini."
		if cred {
			sev = plugincontract.SeverityHigh
			dettaglio = "Il server rimanda qualunque Origin e aggiunge Access-Control-Allow-Credentials: true: ogni sito puo' leggere, con i cookie di sessione del visitatore, i dati delle sue pagine autenticate. Ammettere solo un elenco fisso di origini e non riflettere mai l'header Origin."
		}
		ev["vary_origin"] = variaPerOrigine(r)
		rifl.Finding = nuovoFinding(asset, keyCORSRiflessa, sev, "CORS: Origin arbitraria accettata", dettaglio, ev, riferimentoCORS)
	case origine == "*" && cred:
		wild.Stato = "found"
		wild.Finding = nuovoFinding(asset, keyCORSWildcard, plugincontract.SeverityLow,
			"CORS: wildcard insieme alle credenziali",
			"Access-Control-Allow-Origin: * con Access-Control-Allow-Credentials: true e' una combinazione che i browser rifiutano: indica una configurazione scritta senza criterio, che spesso diventa la riflessione dell'Origin quando qualcuno prova a \"sistemarla\". Togliere le credenziali o elencare le origini ammesse.",
			ev, riferimentoCORS)
	}
	return []Esito{rifl, wild}
}

// ValutaCORSNull esamina la risposta alla GET con Origin: null.
func ValutaCORSNull(asset string, r *Risposta) Esito {
	origine, cred, ev := intestazioniCORS(r)
	e := Esito{Controllo: keyCORSNull, Status: r.Status, Stato: "ok"}
	if origine != "null" {
		return e
	}
	ev["origin_sent"] = "null"
	e.Stato = "found"
	sev := plugincontract.SeverityLow
	dettaglio := "Il server accetta l'Origin \"null\", che qualunque pagina puo' ottenere con un iframe sandbox: equivale ad aprire le risposte a tutti i siti. Non inserire mai \"null\" fra le origini ammesse."
	if cred {
		sev = plugincontract.SeverityHigh
		dettaglio = "Il server accetta l'Origin \"null\" con Access-Control-Allow-Credentials: true: una pagina qualunque, da un iframe sandbox, legge con i cookie del visitatore i dati delle pagine autenticate. Non inserire mai \"null\" fra le origini ammesse."
	}
	e.Finding = nuovoFinding(asset, keyCORSNull, sev, "CORS: Origin null accettata", dettaglio, ev, riferimentoCORS)
	return e
}

func variaPerOrigine(r *Risposta) bool {
	for _, v := range r.Header.Values("Vary") {
		for _, p := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(p), "Origin") {
				return true
			}
		}
	}
	return false
}
