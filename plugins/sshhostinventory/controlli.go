package main

import (
	"context"
	"fmt"
	"strconv"
)

func raccogliPacchetti(ctx context.Context, ex esecutore, inv *Inventario, fam string, o opzioni) {
	var cmd string
	switch fam {
	case "debian":
		inv.Gestore, cmd = "dpkg", cmdDpkg
	case "rhel", "suse":
		inv.Gestore, cmd = "rpm", cmdRpm
	case "alpine":
		inv.Gestore, cmd = "apk", cmdApk
	default:
		if inv.Sistema == nil {
			inv.ErrorePacchetti = "release sconosciuta: " + inv.ErroreSistema
		} else {
			inv.ErrorePacchetti = "distribuzione " + inv.Sistema.ID + " non supportata (dpkg, rpm, apk)"
		}
		return
	}
	inv.Ecosistema = EcosistemaOSV(inv.Sistema)
	if inv.Ecosistema == "" {
		inv.Avvisi = append(inv.Avvisi, "ecosistema OSV non ricavabile per "+inv.Sistema.ID+" "+inv.Sistema.Versione+": indicalo in osv-lookup (ecosystem)")
	}
	e, err := ex.Esegui(ctx, cmd, maxUscitaPacchetti)
	switch {
	case err != nil:
		inv.ErrorePacchetti = inv.Gestore + ": " + err.Error()
		return
	case e.Stato != 0:
		inv.ErrorePacchetti = inv.Gestore + " non riuscito (exit " + strconv.Itoa(e.Stato) + ")"
		return
	case e.Troncato:
		inv.ErrorePacchetti = fmt.Sprintf("elenco dei pacchetti oltre %d MiB", maxUscitaPacchetti>>20)
		return
	}
	var p []Pacchetto
	switch inv.Gestore {
	case "dpkg":
		p = ParseDpkg(e.Uscita)
	case "rpm":
		p = ParseRpm(e.Uscita)
	case "apk":
		p = ParseApk(e.Uscita)
	}
	if len(p) == 0 {
		inv.ErrorePacchetti = inv.Gestore + ": nessun pacchetto nell'uscita"
		return
	}
	if len(p) > o.maxPacc {
		inv.Avvisi = append(inv.Avvisi, fmt.Sprintf("%d pacchetti, tenuti i primi %d (max_packages)", len(p), o.maxPacc))
		p = p[:o.maxPacc]
		inv.PacchettiTroncati = true
	}
	inv.Pacchetti = p
}

func raccogliAscolto(ctx context.Context, ex esecutore, inv *Inventario) {
	e, err := ex.Esegui(ctx, cmdSS, maxUscita)
	if err == nil && e.Stato == 0 && !e.Troncato {
		inv.Ascolto, inv.FonteAscolto = ParseSS(e.Uscita), "ss"
		return
	}
	// Ripiego: le tabelle del kernel, leggibili da qualunque utente.
	letti := 0
	var tutti []Socket
	for _, f := range fileProcNet {
		e, err := ex.Esegui(ctx, "cat "+f.file, maxUscita)
		if err != nil {
			inv.ErroreAscolto = f.file + ": " + err.Error()
			return
		}
		if e.Stato != 0 {
			// tcp6 e udp6 mancano sui kernel senza IPv6.
			continue
		}
		if e.Troncato {
			inv.ErroreAscolto = f.file + " oltre 1 MiB"
			return
		}
		letti++
		tutti = append(tutti, ParseProcNet(e.Uscita, f.proto)...)
	}
	if letti == 0 {
		inv.ErroreAscolto = "ne' ss ne' /proc/net leggibili"
		return
	}
	inv.Ascolto, inv.FonteAscolto = dedupSocket(tutti), "/proc/net"
}

func raccogliAggiornamenti(ctx context.Context, ex esecutore, inv *Inventario, fam string) {
	switch fam {
	case "debian":
		e, err := ex.Esegui(ctx, cmdApt, maxUscita)
		switch {
		case err != nil:
			inv.ErroreAggiornamenti = "apt-get -s: " + err.Error()
		case e.Stato != 0 || e.Troncato:
			inv.ErroreAggiornamenti = "apt-get -s non riuscito (exit " + strconv.Itoa(e.Stato) + ")"
		default:
			inv.Aggiornamenti = ParseApt(e.Uscita)
		}
	case "rhel":
		strumento, cmd := "dnf", cmdDnf
		e, err := ex.Esegui(ctx, cmd, maxUscita)
		if err == nil && e.Stato == statoNonTrovato {
			strumento, cmd = "yum", cmdYum
			e, err = ex.Esegui(ctx, cmd, maxUscita)
		}
		switch {
		case err != nil:
			inv.ErroreAggiornamenti = strumento + ": " + err.Error()
		case e.Troncato:
			inv.ErroreAggiornamenti = strumento + ": uscita oltre 1 MiB"
		case e.Stato == 0 || e.Stato == 100:
			// check-update: 100 = aggiornamenti disponibili, 0 = nessuno.
			inv.Aggiornamenti = ParseCheckUpdate(e.Uscita, strumento)
			if e.Stato == 0 {
				inv.Aggiornamenti.Sicurezza, inv.Aggiornamenti.Totale, inv.Aggiornamenti.Esempi = 0, 0, nil
			}
		default:
			inv.ErroreAggiornamenti = strumento + " check-update non riuscito (exit " + strconv.Itoa(e.Stato) + "): con -C serve la cache dei metadati gia' presente sull'host"
		}
	case "suse":
		e, err := ex.Esegui(ctx, cmdZypper, maxUscita)
		switch {
		case err != nil:
			inv.ErroreAggiornamenti = "zypper: " + err.Error()
		case e.Stato == 0 || e.Stato == 100 || e.Stato == 101:
			inv.Aggiornamenti = ParseZypper(e.Uscita, e.Stato)
		default:
			inv.ErroreAggiornamenti = "zypper patch-check non riuscito (exit " + strconv.Itoa(e.Stato) + ")"
		}
	default:
		if inv.Sistema == nil {
			inv.ErroreAggiornamenti = "release sconosciuta"
		} else {
			// apk non distingue gli aggiornamenti di sicurezza: nessun
			// esito, ed e' stabile da un run all'altro.
			inv.AggiornamentiNA = "il gestore di " + inv.Sistema.ID + " non distingue gli aggiornamenti di sicurezza"
		}
	}
}

func raccogliRiavvio(ctx context.Context, ex esecutore, inv *Inventario, fam string) {
	vero, falso := true, false
	switch fam {
	case "debian":
		e, err := ex.Esegui(ctx, cmdRiavvioDeb, maxUscita)
		switch {
		case err != nil:
			inv.ErroreRiavvio = err.Error()
		case e.Stato == 0:
			inv.Riavvio = &vero
		case e.Stato == 1:
			inv.Riavvio = &falso
		default:
			inv.ErroreRiavvio = "test -e non riuscito (exit " + strconv.Itoa(e.Stato) + ")"
		}
	case "rhel":
		e, err := ex.Esegui(ctx, cmdRiavvioRHEL, maxUscita)
		switch {
		case err != nil:
			inv.ErroreRiavvio = err.Error()
		case e.Stato == statoNonTrovato:
			inv.RiavvioNA = "needs-restarting non installato (pacchetto dnf-utils o yum-utils)"
		case e.Stato == 1:
			inv.Riavvio = &vero
		case e.Stato == 0:
			inv.Riavvio = &falso
		default:
			inv.ErroreRiavvio = "needs-restarting -r non riuscito (exit " + strconv.Itoa(e.Stato) + ")"
		}
	case "suse":
		e, err := ex.Esegui(ctx, cmdRiavvioSUSE, maxUscita)
		switch {
		case err != nil:
			inv.ErroreRiavvio = err.Error()
		case e.Stato == 102:
			inv.Riavvio = &vero
		case e.Stato == 0:
			inv.Riavvio = &falso
		default:
			inv.ErroreRiavvio = "zypper needs-rebooting non riuscito (exit " + strconv.Itoa(e.Stato) + ")"
		}
	default:
		if inv.Sistema == nil {
			inv.ErroreRiavvio = "release sconosciuta"
		} else {
			inv.RiavvioNA = "nessun indicatore di riavvio noto per " + inv.Sistema.ID
		}
	}
}
