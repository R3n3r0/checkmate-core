package main

import (
	"fmt"

	"go-va-continous-scanner/plugincontract"
)

func (ris *Risultato) mappa(host string, porta int) map[string]any {
	m := map[string]any{
		"host": host, "port": porta, "banner": ris.Banner, "banner_code": ris.CodiceBanner,
		"features": nonNil(ris.Funzioni), "auth_tls": string(ris.AuthTLS),
		"anonymous": string(ris.Anonimo), "complete": ris.Completo(),
	}
	if ris.AuthTLSDa != "" {
		m["auth_tls_source"] = ris.AuthTLSDa
	}
	if ris.CodiceUser != 0 {
		m["user_code"] = ris.CodiceUser
	}
	if ris.CodicePass != 0 {
		m["pass_code"] = ris.CodicePass
	}
	if ris.Anonimo == EsitoSi {
		m["pwd"] = ris.Cartella
		m["entries"] = nonNil(ris.Voci)
		m["entries_truncated"] = ris.VociOltre
		if ris.ErroreList != "" {
			m["list_error"] = ris.ErroreList
		}
	}
	if ris.Nota != "" {
		m["note"] = ris.Nota
	}
	return m
}

func nonNil(l []string) []string {
	if l == nil {
		return []string{}
	}
	return l
}

// Valuta produce le righe della tabella e i finding.
func Valuta(host string, porta int, ris *Risultato) ([]map[string]any, []plugincontract.Finding) {
	var righe []map[string]any
	var fs []plugincontract.Finding
	riga := func(check, valore string, sev plugincontract.Severity) {
		righe = append(righe, map[string]any{"check": check, "value": valore, "severity": string(sev)})
	}
	add := func(key string, sev plugincontract.Severity, titolo, dettaglio string, ev map[string]any) {
		f := plugincontract.Finding{
			Asset: host, Kind: kind, Key: key, Severity: sev, Title: titolo, Detail: dettaglio,
			Port: porta, Protocol: "tcp", Evidence: ev,
		}
		if f.Normalize() {
			fs = append(fs, f)
		}
	}

	add("banner", plugincontract.SeverityInfo, "Server FTP: "+tronca(nonVuoto(ris.Banner, "banner vuoto"), 100),
		"Il banner rivela spesso software e versione: confrontarla con le CVE note.",
		map[string]any{"banner": ris.Banner, "code": ris.CodiceBanner})
	riga("banner", ris.Banner, plugincontract.SeverityInfo)
	if ris.Nota != "" {
		riga("nota", ris.Nota, "")
	}

	switch ris.Anonimo {
	case EsitoSi:
		add("anonymous-login", plugincontract.SeverityHigh, "FTP accetta il login anonimo",
			"Chiunque puo' accedere senza credenziali e leggere i file esposti (e, se permesso, scriverne). Disattivare l'accesso anonimo o limitarlo a una cartella pubblica in sola lettura.",
			map[string]any{"user": "anonymous", "user_code": ris.CodiceUser, "pass_code": ris.CodicePass, "pwd": ris.Cartella})
		v := "accettato"
		if ris.Cartella != "" {
			v += ", cartella " + ris.Cartella
		}
		if ris.Voci != nil {
			v += fmt.Sprintf(", %d voci", len(ris.Voci))
			if ris.VociOltre {
				v += " (elenco troncato)"
			}
		}
		riga("login anonimo", v, plugincontract.SeverityHigh)
	case EsitoNo:
		riga("login anonimo", "rifiutato", plugincontract.SeverityInfo)
	case EsitoIncerto:
		riga("login anonimo", "esito incerto", "")
	}

	switch ris.AuthTLS {
	case EsitoNo:
		add("cleartext-only", plugincontract.SeverityMedium, "FTP solo in chiaro: AUTH TLS non supportato",
			"Credenziali e file viaggiano in chiaro. Abilitare FTPS esplicito (AUTH TLS) e richiederlo per il login, oppure passare a SFTP.",
			map[string]any{"features": nonNil(ris.Funzioni)})
		riga("auth tls", "non supportato", plugincontract.SeverityMedium)
	case EsitoSi:
		riga("auth tls", "supportato", plugincontract.SeverityInfo)
	case EsitoIncerto:
		riga("auth tls", "esito incerto", "")
	}
	return righe, fs
}

func nonVuoto(s, alt string) string {
	if s == "" {
		return alt
	}
	return s
}
