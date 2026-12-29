package main

import (
	"fmt"
	"strings"

	"go-va-continous-scanner/plugincontract"
)

// testo rende leggibili i byte ricevuti: righe pulite dai caratteri di
// controllo, unite con " | ", al massimo maxTesto caratteri.
func testo(b []byte) string {
	var righe []string
	for _, r := range strings.Split(string(b), "\n") {
		if r = strings.TrimSpace(pulisci(r)); r != "" {
			righe = append(righe, r)
		}
	}
	return tronca(strings.Join(righe, " | "), maxTesto)
}

func pulisci(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r == 0xfffd {
			return -1
		}
		return r
	}, strings.ToValidUTF8(s, ""))
}

func tronca(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return strings.ToValidUTF8(s[:n], "") + "…"
}

func (e Esito) riga() map[string]any {
	return map[string]any{
		"port": e.Porta, "state": e.Stato, "service": e.Servizio, "product": e.Prodotto,
		"version": e.Versione, "banner": e.Banner, "probe": e.Sonda,
	}
}

// servizio e' la riga dell'uscita services: i campi che cve-lookup legge
// (host, port, protocol, product, version) piu' servizio e banner.
func (e Esito) servizio(host string) map[string]any {
	return map[string]any{
		"host": host, "port": e.Porta, "protocol": "tcp", "state": "open",
		"service": e.Servizio, "product": e.Prodotto, "version": e.Versione, "banner": e.Banner,
	}
}

func (e Esito) finding(host string) plugincontract.Finding {
	nome := nonVuoto(e.Servizio, "servizio sconosciuto")
	titolo := fmt.Sprintf("%s su tcp/%d", nome, e.Porta)
	if pv := strings.TrimSpace(e.Prodotto + " " + e.Versione); pv != "" {
		titolo += ": " + pv
	}
	ev := map[string]any{"banner": e.Banner, "service": e.Servizio, "product": e.Prodotto, "version": e.Versione}
	if e.Sonda != "" {
		ev["probe"] = e.Sonda
	}
	return plugincontract.Finding{
		Asset: host, Kind: kind, Key: fmt.Sprintf("tcp/%d", e.Porta), Severity: plugincontract.SeverityInfo,
		Title:  titolo,
		Detail: "Il servizio si presenta con questo banner. Software e versione esposti aiutano chi attacca: confrontarli con le CVE note (cve-lookup) e, dove possibile, ridurre cio' che il banner rivela.",
		Port:   e.Porta, Protocol: "tcp", Evidence: ev,
	}
}

func nonVuoto(s, alt string) string {
	if s == "" {
		return alt
	}
	return s
}
