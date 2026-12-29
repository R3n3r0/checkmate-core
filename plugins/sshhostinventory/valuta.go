package main

import (
	"fmt"
	"strconv"
	"strings"

	"go-va-continous-scanner/plugincontract"
)

// Valuta produce le righe della tabella e i finding. Un finding nasce solo da
// un controllo con esito certo; la chiamata a Completo decide se l'uscita
// findings si emette.
func Valuta(host string, inv *Inventario, o opzioni) ([]map[string]any, []plugincontract.Finding) {
	var righe []map[string]any
	var fs []plugincontract.Finding
	riga := func(check, valore string, sev plugincontract.Severity, nota string) {
		righe = append(righe, map[string]any{"check": check, "value": valore, "severity": string(sev), "note": nota})
	}
	nuovo := func(k, key string, sev plugincontract.Severity, titolo, dettagli string, ev map[string]any) {
		f := plugincontract.Finding{Asset: host, Kind: k, Key: key, Severity: sev, Title: titolo, Detail: dettagli, Evidence: ev}
		if f.Normalize() {
			fs = append(fs, f)
		}
	}

	// Release.
	if s := inv.Sistema; s == nil {
		riga("os", "sconosciuta", "", inv.ErroreSistema)
	} else {
		riga("os", s.Testo, "", strings.TrimSpace(s.ID+" "+s.Versione+" · kernel "+s.Kernel))
		switch e := inv.EOL; {
		case o.cfg.SaltaEOL:
			riga("os_eol", "", "", "Controllo EOL disattivato")
		case inv.ErroreEOL != "":
			riga("os_eol", "incerto", "", inv.ErroreEOL)
		case e == nil:
			riga("os_eol", "non valutabile", "", inv.EOLNA)
		case e.Esito.FuoriSupporto:
			sev := plugincontract.SeverityMedium
			if e.Esito.GiorniOltre > 365 && !e.Esito.SoloEstesa {
				sev = plugincontract.SeverityHigh
			}
			nome := etichettaCiclo(e)
			nota := "Fuori supporto dal " + e.Esito.Ciclo.FineSupporto
			if e.Esito.SoloEstesa {
				nota += " (solo supporto esteso a pagamento fino al " + e.Esito.Ciclo.FineEstesa + ")"
			}
			riga("os_eol", nome, sev, nota)
			dett := fmt.Sprintf("%s e' fuori supporto ordinario: niente piu' aggiornamenti di sicurezza dalla distribuzione.", nome)
			if e.Esito.SoloEstesa {
				dett += " Resta il supporto esteso a pagamento (ESU/ELTS/ESM): verificare che sia attivo sull'host."
			}
			dett += " Pianificare l'aggiornamento a una release supportata."
			ev := map[string]any{
				"product": e.Slug, "cycle": e.Esito.Ciclo.Nome, "os_release": s.Testo, "version_id": s.Versione,
				"eol": true, "extended_only": e.Esito.SoloEstesa, "source": "endoflife.date", "precision": "release",
			}
			if e.Esito.Ciclo.FineSupporto != "" {
				ev["eol_from"] = e.Esito.Ciclo.FineSupporto
			}
			if e.Esito.Ciclo.FineEstesa != "" {
				ev["extended_until"] = e.Esito.Ciclo.FineEstesa
			}
			nuovo(kindEOL, "os-eol/"+e.Slug+"/"+e.Esito.Ciclo.Nome, sev, nome+" fuori supporto", dett, ev)
		default:
			nota := "Supportata"
			if e.Esito.Ciclo.FineSupporto != "" {
				nota += " fino al " + e.Esito.Ciclo.FineSupporto
			}
			riga("os_eol", etichettaCiclo(e), "", nota)
		}
	}

	// Pacchetti.
	if o.controlli[ctrlPacchetti] {
		switch {
		case inv.ErrorePacchetti != "":
			riga("packages", "incerto", "", inv.ErrorePacchetti)
		default:
			nota := inv.Gestore
			if inv.Ecosistema != "" {
				nota += " · ecosistema OSV " + inv.Ecosistema
			}
			riga("packages", strconv.Itoa(len(inv.Pacchetti)), "", nota)
		}
	}

	// Socket in ascolto.
	if o.controlli[ctrlAscolto] {
		if inv.ErroreAscolto != "" {
			riga("listening", "incerto", "", inv.ErroreAscolto)
		} else {
			esterni := inv.porteAscolto()
			riga("listening", joinInt(esterni), "", fmt.Sprintf("%d socket (fonte %s), %d porte TCP fuori dal loopback", len(inv.Ascolto), inv.FonteAscolto, len(esterni)))
		}
	}

	// Aggiornamenti di sicurezza.
	if o.controlli[ctrlUpdate] {
		switch a := inv.Aggiornamenti; {
		case inv.ErroreAggiornamenti != "":
			riga("security_updates", "incerto", "", inv.ErroreAggiornamenti)
		case a == nil:
			riga("security_updates", "non valutabile", "", inv.AggiornamentiNA)
		case a.Sicurezza > 0:
			sev := plugincontract.SeverityMedium
			riga("security_updates", strconv.Itoa(a.Sicurezza), sev, fmt.Sprintf("%d aggiornamenti in attesa, %d di sicurezza (%s)", a.Totale, a.Sicurezza, a.Strumento))
			nuovo(kind, "security-updates-pending", sev, "Aggiornamenti di sicurezza non installati",
				fmt.Sprintf("%s riporta %d aggiornamenti di sicurezza non installati (su %d in attesa). Il conteggio si basa sui metadati gia' presenti sull'host: il plugin non aggiorna gli indici. Installare gli aggiornamenti e programmare l'aggiornamento automatico di sicurezza (unattended-upgrades, dnf-automatic).", a.Strumento, a.Sicurezza, a.Totale),
				map[string]any{"tool": a.Strumento, "security": a.Sicurezza, "total": a.Totale, "examples": a.Esempi})
		default:
			riga("security_updates", "0", "", fmt.Sprintf("%d aggiornamenti in attesa, nessuno di sicurezza (%s)", a.Totale, a.Strumento))
		}
	}

	// Riavvio richiesto.
	if o.controlli[ctrlRiavvio] {
		switch r := inv.Riavvio; {
		case inv.ErroreRiavvio != "":
			riga("reboot_required", "incerto", "", inv.ErroreRiavvio)
		case r == nil:
			riga("reboot_required", "non valutabile", "", inv.RiavvioNA)
		case *r:
			riga("reboot_required", "si'", plugincontract.SeverityLow, "Aggiornamenti installati in attesa di riavvio")
			ev := map[string]any{}
			if inv.Sistema != nil {
				ev["kernel"] = inv.Sistema.Kernel
			}
			nuovo(kind, "reboot-required", plugincontract.SeverityLow, "Riavvio richiesto per completare gli aggiornamenti",
				"L'host ha aggiornamenti installati (spesso kernel o librerie di base) che diventano attivi solo dopo un riavvio: fino ad allora gira la versione vulnerabile. Pianificare il riavvio.",
				ev)
		default:
			riga("reboot_required", "no", "", "")
		}
	}

	// sshd -T.
	if o.controlli[ctrlSSHD] {
		if inv.ErroreSSHD != "" {
			riga("sshd", "incerto", "", inv.ErroreSSHD)
		} else {
			deboli := 0
			for _, r := range regoleSSHD {
				v, ok := inv.SSHD[r.chiave]
				if !ok || !r.debole(v) {
					continue
				}
				deboli++
				riga("sshd/"+r.key, v, r.sev, r.titolo)
				nuovo(kind, "sshd/"+r.key, r.sev, r.titolo, r.dettagli, map[string]any{"directive": r.chiave, "value": v, "source": "sshd -T"})
			}
			if deboli == 0 {
				riga("sshd", "ok", "", "Nessuna direttiva debole fra quelle controllate")
			}
		}
	}
	return righe, fs
}

func etichettaCiclo(e *EsitoEOL) string {
	if e.Esito.Ciclo.Etichetta != "" {
		return e.Esito.Ciclo.Etichetta
	}
	return e.Slug + " " + e.Esito.Ciclo.Nome
}
