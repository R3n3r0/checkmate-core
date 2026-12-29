package main

import (
	"strconv"
	"time"

	"go-va-continous-scanner/plugincontract"
)

func informaSecurityTxt(r *Risposta) *nota {
	t := r.testo()
	if r.Status != 200 || html(r) || !contattoSec.MatchString(t) {
		return &nota{
			Gravita:   plugincontract.SeverityInfo,
			Titolo:    "security.txt assente",
			Dettaglio: "Senza /.well-known/security.txt chi trova una vulnerabilita' non sa a chi segnalarla (RFC 9116).",
			Evidenza:  map[string]any{"present": false},
		}
	}
	ev := map[string]any{"present": true, "contacts": len(contattoSec.FindAllStringIndex(t, -1))}
	if m := scadenzaSec.FindStringSubmatch(t); m != nil {
		ev["expires"] = tronca(m[1], 40)
		if scad, err := time.Parse(time.RFC3339, m[1]); err == nil && scad.Before(adesso()) {
			return &nota{
				Gravita:   plugincontract.SeverityLow,
				Titolo:    "security.txt scaduto",
				Dettaglio: "Il campo Expires e' nel passato: per RFC 9116 il file non va piu' considerato valido. Aggiornarlo.",
				Evidenza:  ev,
			}
		}
	}
	return &nota{Gravita: plugincontract.SeverityInfo, Titolo: "security.txt presente", Evidenza: ev}
}

func informaRobots(r *Risposta) *nota {
	t := r.testo()
	if r.Status != 200 || html(r) || !agenteRobots.MatchString(t) {
		return nil
	}
	var vietati []string
	visti := map[string]bool{}
	for _, m := range vietatoRobot.FindAllStringSubmatch(t, -1) {
		p := tronca(m[1], maxLunghezzaVoc)
		if p == "" || visti[p] {
			continue
		}
		visti[p] = true
		vietati = append(vietati, p)
	}
	totale := len(vietati)
	if len(vietati) > maxChiavi {
		vietati = vietati[:maxChiavi]
	}
	if vietati == nil {
		vietati = []string{}
	}
	return &nota{
		Gravita:   plugincontract.SeverityInfo,
		Titolo:    "robots.txt presente (" + strconv.Itoa(totale) + " percorsi esclusi)",
		Dettaglio: "I percorsi esclusi non sono protetti, solo segnalati ai crawler: spesso indicano aree amministrative o riservate da verificare.",
		Evidenza:  map[string]any{"disallow": vietati, "disallow_total": totale},
	}
}

// adesso e' sostituibile nei test.
var adesso = time.Now
