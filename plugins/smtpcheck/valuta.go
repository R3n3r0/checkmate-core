package main

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"go-va-continous-scanner/plugincontract"
)

func (ris *Risultato) mappa(o opzioni) map[string]any {
	m := map[string]any{
		"host": o.Host, "port": o.Porta,
		"banner": ris.Banner, "banner_code": ris.CodiceBanner, "software": ris.Software,
		"esmtp": ris.EHLO, "extensions": nonNil(ris.Estensioni),
		"starttls": ris.StartTLS, "auth_mechanisms": nonNil(ris.AuthPrimaTLS),
		"vrfy_advertised": ris.VRFYAnnunciato, "expn_advertised": ris.EXPNAnnunciato,
		"complete": ris.Completo,
	}
	if ris.Size >= 0 {
		m["size"] = ris.Size
	}
	if ris.Nota != "" {
		m["note"] = ris.Nota
	}
	if ris.VRFY != nil {
		m["vrfy"] = map[string]any{"code": ris.VRFY.Codice, "text": ris.VRFY.testo(), "enabled": vrfyAbilitato(ris.VRFY)}
	}
	if t := ris.TLS; t != nil {
		tm := map[string]any{"ok": t.Errore == ""}
		if t.Errore != "" {
			tm["error"] = t.Errore
		} else {
			tm["version"], tm["cipher"] = t.Versione, t.Cipher
			tm["auth_mechanisms"] = nonNil(ris.AuthDopoTLS)
			if !t.Scadenza.IsZero() {
				tm["cert_not_after"] = t.Scadenza.Format(time.RFC3339)
				tm["cert_days_left"] = int(time.Until(t.Scadenza).Hours() / 24)
				tm["cert_subject"], tm["cert_issuer"] = t.Soggetto, t.Emittente
			}
		}
		m["tls"] = tm
	}
	if e := ris.Relay; e != nil {
		rm := map[string]any{"tested": e.Eseguito, "open": e.Aperto, "over_tls": e.SuTLS}
		if e.CodiceMail != 0 {
			rm["mail_from_code"] = e.CodiceMail
		}
		if e.CodiceRcpt != 0 {
			rm["rcpt_to_code"] = e.CodiceRcpt
		}
		if e.Motivo != "" {
			rm["reason"] = e.Motivo
		}
		m["relay"] = rm
	}
	return m
}

func nonNil(l []string) []string {
	if l == nil {
		return []string{}
	}
	return l
}

// vrfyAbilitato: 250/251 confermano l'utente, cioe' VRFY rivela gli account.
// 252 ("non verificabile, ma accetto") e i 5xx di comando non implementato o
// disattivato non rivelano nulla.
func vrfyAbilitato(r *Risposta) bool { return r != nil && (r.Codice == 250 || r.Codice == 251) }

// Valuta produce le righe della tabella e i finding.
func Valuta(o opzioni, ris *Risultato) ([]map[string]any, []plugincontract.Finding) {
	var righe []map[string]any
	var fs []plugincontract.Finding
	riga := func(check, valore string, sev plugincontract.Severity) {
		righe = append(righe, map[string]any{"check": check, "value": valore, "severity": string(sev)})
	}
	add := func(key string, sev plugincontract.Severity, titolo, dettaglio string, ev map[string]any) {
		f := plugincontract.Finding{
			Asset: o.Host, Kind: kind, Key: key, Severity: sev, Title: titolo, Detail: dettaglio,
			Port: o.Porta, Protocol: "tcp", Evidence: ev,
		}
		if f.Normalize() {
			fs = append(fs, f)
		}
	}

	ev := map[string]any{"banner": ris.Banner, "code": ris.CodiceBanner}
	if ris.Software != "" {
		ev["software"] = ris.Software
	}
	add("banner", plugincontract.SeverityInfo,
		fmt.Sprintf("Server SMTP: %s", nonVuoto(ris.Software, tronca(ris.Banner, 80))),
		"Il banner rivela il software e a volte la versione: confrontarla con le CVE note.", ev)
	riga("banner", ris.Banner, plugincontract.SeverityInfo)
	if ris.Nota != "" {
		riga("nota", ris.Nota, "")
	}
	if !ris.Completo && ris.VRFY == nil {
		return righe, fs
	}

	// STARTTLS
	switch {
	case !ris.StartTLS:
		add("starttls-missing", plugincontract.SeverityMedium, "SMTP senza STARTTLS",
			"Il server non annuncia STARTTLS: la posta e le eventuali credenziali viaggiano in chiaro. Configurare un certificato e abilitare STARTTLS.",
			map[string]any{"extensions": nonNil(ris.Estensioni), "esmtp": ris.EHLO})
		riga("starttls", "non offerto", plugincontract.SeverityMedium)
	case ris.TLS != nil && ris.TLS.Errore != "":
		add("starttls-missing", plugincontract.SeverityMedium, "SMTP annuncia STARTTLS ma la negoziazione fallisce",
			"STARTTLS e' annunciato ma non porta a una sessione cifrata: i client ricadono sul chiaro. Verificare certificato e protocolli del server.",
			map[string]any{"error": ris.TLS.Errore})
		riga("starttls", ris.TLS.Errore, plugincontract.SeverityMedium)
	case ris.TLS != nil:
		v := ris.TLS.Versione
		if !ris.TLS.Scadenza.IsZero() {
			v += ", certificato valido fino al " + ris.TLS.Scadenza.Format("2006-01-02")
		}
		riga("starttls", v, plugincontract.SeverityInfo)
	}

	// AUTH in chiaro
	var inChiaro []string
	for _, m := range ris.AuthPrimaTLS {
		if m == "PLAIN" || m == "LOGIN" {
			inChiaro = append(inChiaro, m)
		}
	}
	if len(inChiaro) > 0 {
		add("auth-cleartext", plugincontract.SeverityHigh,
			fmt.Sprintf("SMTP offre AUTH %s prima di STARTTLS", strings.Join(inChiaro, "/")),
			"Le credenziali di AUTH PLAIN e LOGIN viaggiano solo codificate in base64: prima di STARTTLS chiunque sul percorso le legge. Offrire AUTH solo dopo STARTTLS (in Postfix smtpd_tls_auth_only = yes).",
			map[string]any{"mechanisms": ris.AuthPrimaTLS})
		riga("auth prima di TLS", strings.Join(ris.AuthPrimaTLS, " "), plugincontract.SeverityHigh)
	} else if len(ris.AuthPrimaTLS) > 0 {
		riga("auth prima di TLS", strings.Join(ris.AuthPrimaTLS, " "), plugincontract.SeverityInfo)
	}

	// VRFY
	if ris.VRFY != nil {
		if vrfyAbilitato(ris.VRFY) {
			add("vrfy-enabled", plugincontract.SeverityLow, "SMTP risponde a VRFY",
				"VRFY conferma l'esistenza degli account: permette di enumerare gli utenti. Disattivarlo (in Postfix disable_vrfy_command = yes).",
				map[string]any{"code": ris.VRFY.Codice, "response": ris.VRFY.testo(), "name": nomeVRFY, "expn_advertised": ris.EXPNAnnunciato})
			riga("vrfy", fmt.Sprintf("%d %s", ris.VRFY.Codice, ris.VRFY.testo()), plugincontract.SeverityLow)
		} else {
			riga("vrfy", fmt.Sprintf("%d %s", ris.VRFY.Codice, ris.VRFY.testo()), plugincontract.SeverityInfo)
		}
	}
	if ris.Size >= 0 {
		riga("size", strconv.FormatInt(ris.Size, 10), plugincontract.SeverityInfo)
	}

	// Relay
	if e := ris.Relay; e != nil {
		switch {
		case e.Aperto:
			dom := o.A[strings.LastIndex(o.A, "@")+1:]
			add("open-relay", plugincontract.SeverityCritical, "SMTP open relay: accetta posta per un dominio esterno",
				"Il server ha accettato RCPT TO verso un dominio esterno senza autenticazione: chiunque puo' usarlo per inviare spam o phishing a suo nome. Limitare il relay alle reti e agli utenti autenticati.",
				map[string]any{"mail_from_code": e.CodiceMail, "rcpt_to_code": e.CodiceRcpt, "rcpt_to_response": e.TestoRcpt, "rcpt_domain": dom, "over_tls": e.SuTLS})
			riga("open relay", fmt.Sprintf("RCPT accettato (%d)", e.CodiceRcpt), plugincontract.SeverityCritical)
		case e.Eseguito:
			riga("open relay", "no: "+e.Motivo, plugincontract.SeverityInfo)
		default:
			riga("open relay", "non concluso: "+e.Motivo, "")
		}
	}
	return righe, fs
}

func nonVuoto(s, alt string) string {
	if s == "" {
		return alt
	}
	return s
}
