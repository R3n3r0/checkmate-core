package main

import (
	"fmt"
	"go-va-continous-scanner/plugincontract"
	"math"
)

// Valuta produce le righe della tabella e i finding.
func Valuta(o opzioni, r *Risultato) ([]map[string]any, []plugincontract.Finding) {
	righe := []map[string]any{}
	var fs []plugincontract.Finding
	riga := func(check, valore string, sev plugincontract.Severity) {
		righe = append(righe, map[string]any{"check": check, "value": valore, "severity": string(sev)})
	}
	add := func(f plugincontract.Finding) {
		f.Asset, f.Kind, f.Port, f.Protocol = o.Host, kind, o.Porta, "udp"
		if f.Normalize() {
			fs = append(fs, f)
		}
	}
	if r.Rifiutato {
		riga("porta", "chiusa (ICMP port unreachable)", "")
	}

	if c := r.Orologio; c != nil {
		v := fmt.Sprintf("stratum %d, offset %.3f ms, ritardo %.3f ms", c.Stratum, ms(c.Offset), ms(c.Ritardo))
		if c.Kiss != "" {
			v = "kiss-o'-death " + c.Kiss
		} else if c.RefID != "" {
			v += ", riferimento " + c.RefID
		}
		riga("query client", v, plugincontract.SeverityInfo)
	} else if !r.Rifiutato {
		riga("query client", "nessuna risposta", "")
	}

	if c := r.Mode6; c != nil {
		switch {
		case c.Risposto && !c.Errore:
			ev := map[string]any{"variables": c.Conteggio}
			for k, v := range c.Variabili {
				ev[k] = v
			}
			titolo := "NTP risponde alle query di controllo (mode 6 READVAR)"
			if v := c.Variabili["version"]; v != "" {
				titolo += ": " + tronca(v, 80)
			}
			add(plugincontract.Finding{
				Key: "mode6-readvar", Severity: plugincontract.SeverityLow, Title: titolo,
				Detail:   "Chiunque puo' leggere versione di ntpd, sistema operativo e stato del server, e usare le query di controllo per una modesta amplificazione. Limitarle con 'restrict default noquery' (ntpd) o passare a chrony.",
				Evidence: ev,
			})
			riga("mode 6 readvar", fmt.Sprintf("risponde, %d variabili", c.Conteggio), plugincontract.SeverityLow)
		case c.Risposto:
			riga("mode 6 readvar", "rifiutata dal server", plugincontract.SeverityInfo)
		default:
			riga("mode 6 readvar", "nessuna risposta", plugincontract.SeverityInfo)
		}
	}

	if c := r.Mode7; c != nil {
		switch {
		case c.Abilitata:
			f := plugincontract.Finding{
				Key: "mode7-monlist", Severity: plugincontract.SeverityHigh,
				Title:  "NTP risponde a monlist (mode 7): amplificazione DDoS",
				Detail: "MON_GETLIST restituisce fino a 600 indirizzi di client in risposta a un pacchetto di 48 byte: con l'indirizzo sorgente falsificato il server diventa un amplificatore (CVE-2013-5211). Aggiornare ntpd (4.2.7p26 o successivo), 'disable monitor' o 'restrict default noquery'.",
				Evidence: map[string]any{"packets": c.Pacchetti, "bytes": c.Byte, "entries": c.Voci,
					"amplification": math.Round(float64(c.Byte)/lunghezzaMonlist*10) / 10, "error_code": c.CodiceErr, "truncated": c.Troncata},
				References: []string{"https://nvd.nist.gov/vuln/detail/CVE-2013-5211", "https://www.cisa.gov/news-events/alerts/2014/01/13/ntp-amplification-attacks-using-cve-2013-5211"},
			}
			add(f)
			riga("mode 7 monlist", fmt.Sprintf("risponde: %d pacchetti, %d byte", c.Pacchetti, c.Byte), plugincontract.SeverityHigh)
		case c.Risposto:
			riga("mode 7 monlist", fmt.Sprintf("rifiutata (codice %d)", c.CodiceErr), plugincontract.SeverityInfo)
		default:
			riga("mode 7 monlist", "nessuna risposta", plugincontract.SeverityInfo)
		}
	}
	return righe, fs
}
