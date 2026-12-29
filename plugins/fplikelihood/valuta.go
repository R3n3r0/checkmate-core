package main

import (
	"fmt"
	"strings"
)

// confronta usa il confronto della famiglia.
func confronta(fam, a, b string, eredita bool) int {
	if fam == famRedHat {
		return ConfrontaRPM(a, b, eredita)
	}
	return ConfrontaDpkg(a, b, eredita)
}

// sceltaFix sceglie la versione corretta con cui confrontare l'installata.
// Con piu' versioni si prende la piu' alta (la scelta prudente: e' piu'
// difficile superarla); per Red Hat prima quelle dello stesso flusso
// dell'host (el9_4 con el9_4), perche' un flusso EUS ha la sua correzione.
func sceltaFix(fam, installata string, fix []string) string {
	candidati := fix
	if fam == famRedHat {
		if fl := flussoRPM(installata); fl != "" {
			var stessi []string
			for _, f := range fix {
				if flussoRPM(f) == fl {
					stessi = append(stessi, f)
				}
			}
			if len(stessi) > 0 {
				candidati = stessi
			}
		}
	}
	scelta := ""
	for _, f := range candidati {
		if scelta == "" || confronta(fam, f, scelta, false) > 0 {
			scelta = f
		}
	}
	return scelta
}

// valutaCVE confronta il contesto con quello che la fonte dice di una CVE.
func valutaCVE(c Contesto, cve string, d DatiCVE) EsitoCVE {
	e := EsitoCVE{CVE: cve, Esito: esitoIgnoto}
	fam, rel := c.Distro.Famiglia, c.Distro.Release
	etichetta := etichetteFonte[fam]
	if !d.Trovata {
		e.Motivo = etichetta + " non ha un record per " + cve
		return e
	}
	release := []string{rel}
	if fam == famUbuntu && strings.Contains(c.Installata, "esm") {
		// Ubuntu Pro (ESM) ha le sue correzioni: con una versione +esm valgono prima quelle.
		release = []string{"pro:" + rel, rel}
	}
	var st StatoPacchetto
	trovato := false
	conosciuti := 0
	for _, p := range c.Pacchetti {
		perRel, ok := d.Pacchetti[p]
		if !ok {
			continue
		}
		conosciuti++
		for _, r := range release {
			if s, ok := perRel[r]; ok {
				st, trovato, e.Pacchetto, e.Release = s, true, p, r
				break
			}
		}
		if trovato {
			break
		}
	}
	if !trovato {
		if conosciuti > 0 {
			e.Motivo = fmt.Sprintf("%s non dà uno stato di %s per %s", etichetta, strings.Join(c.Pacchetti, ", "), c.Distro)
		} else {
			e.Motivo = fmt.Sprintf("%s non elenca %s fra i pacchetti di %s", etichetta, strings.Join(c.Pacchetti, ", "), cve)
		}
		return e
	}
	e.Nota = st.Nota
	descr := fmt.Sprintf("%s, %s %s", etichetta, e.Pacchetto, c.Distro)
	switch st.Stato {
	case statoNonAffetto:
		e.Esito = esitoNonAffetto
		e.Motivo = descr + ": non affetto"
	case statoAperto:
		e.Esito = esitoAffetto
		e.Motivo = descr + ": vulnerabile, senza correzione"
		if st.Nota != "" {
			e.Motivo += " (" + st.Nota + ")"
		}
	case statoCorretto:
		fix := sceltaFix(fam, c.Installata, st.Fix)
		e.Fix = fix
		if c.Installata == "" {
			e.Motivo = descr + ": corretto in " + fix + ", ma la versione installata è ignota"
			return e
		}
		eredita := !strings.Contains(c.Installata, ":")
		e.epocaEreditata = eredita && epocaDi(fix)
		if confronta(fam, c.Installata, fix, eredita) >= 0 {
			e.Esito = esitoCorretto
			e.Motivo = fmt.Sprintf("%s: installata %s, corretta da %s", descr, c.Installata, fix)
		} else {
			e.Esito = esitoAffetto
			e.Motivo = fmt.Sprintf("%s: installata %s, precedente alla correzione %s", descr, c.Installata, fix)
		}
	default:
		e.Motivo = descr + ": stato non ancora deciso"
	}
	return e
}

// Combina gli esiti delle CVE: il finding e' un falso positivo solo se lo
// e' per tutte. Una sola CVE confermata, o non valutabile, basta a non
// proporlo.
func combina(es []EsitoCVE) string {
	tutteNA, ignota := true, false
	for _, e := range es {
		switch e.Esito {
		case esitoAffetto:
			return esitoAffetto
		case esitoIgnoto:
			ignota = true
		}
		if e.Esito != esitoNonAffetto {
			tutteNA = false
		}
	}
	switch {
	case ignota || len(es) == 0:
		return esitoIgnoto
	case tutteNA:
		return esitoNonAffetto
	}
	return esitoCorretto
}

// pronto dice se il contesto basta per chiedere alla fonte, e se no perche'.
func pronto(c Contesto, fonti map[string]bool) (bool, string) {
	switch {
	case c.Distro.Vuota():
		if len(c.Note) > 0 {
			return false, c.Note[0]
		}
		return false, "distribuzione dell'host sconosciuta: collega un inventario o indicala in assets"
	case !fonti[c.Distro.Famiglia]:
		return false, "fonte " + c.Distro.Famiglia + " disattivata in sources"
	case c.Distro.Release == "":
		return false, "release di " + c.Distro.Famiglia + " sconosciuta: indicala in assets (es. " + c.Distro.Famiglia + ":12)"
	case len(c.Pacchetti) == 0:
		return false, "pacchetto della distribuzione non ricavabile dal finding: collega un inventario o indica il prodotto in products"
	}
	return true, ""
}

// Valuta completa la valutazione di un finding con i dati della fonte. dati
// e' CVE → dati per la fonte della distribuzione; una CVE che manca non e'
// stata letta.
func Valuta(v *Valutazione, dati map[string]DatiCVE) {
	for _, cve := range v.CVE {
		d, ok := dati[cve]
		if !ok {
			v.PerCVE = append(v.PerCVE, EsitoCVE{CVE: cve, Esito: esitoIgnoto, Motivo: etichetteFonte[v.Fonte] + " non ha risposto per " + cve})
			continue
		}
		v.PerCVE = append(v.PerCVE, valutaCVE(v.Contesto, cve, d))
	}
	v.Esito = combina(v.PerCVE)
	v.Probabilita = probabilita(v)
	v.Confidenza = confidenza(v.Probabilita)
	motivi := make([]string, 0, len(v.PerCVE))
	for _, e := range v.PerCVE {
		if len(v.PerCVE) > 1 {
			motivi = append(motivi, e.CVE+": "+e.Motivo)
		} else {
			motivi = append(motivi, e.Motivo)
		}
	}
	v.Motivo = strings.Join(motivi, "; ")
}
