package main

// Resa dei finding in testo semplice (corpo dell'email) e adattamento del
// rapporto alla forma che l'invio email gia' conosce.

import (
	"fmt"
	"strings"

	"go-va-continous-scanner/plugins/consegna"
)

func rigaTesto(v consegna.Voce) string {
	asset := consegna.Tronca(consegna.Pulisci(v.Asset), maxAssetVoce)
	titolo := consegna.Tronca(consegna.Pulisci(v.Title), maxTitoloVoce)
	return fmt.Sprintf("[%s] %s — %s", gravitaRiga(v), dovePorta(v, asset), titolo)
}

// testoFinding e' il corpo in testo semplice. Gli elementi oltre maxTesto
// finiscono fra gli "altri", come quelli oltre max_items.
func testoFinding(r rapporto) string {
	var b strings.Builder
	b.WriteString(r.Sommario + "\n")
	if r.Contesto != nil {
		b.WriteString(consegna.Pulisci(r.Contesto.Titolo+": "+r.Contesto.Sommario) + "\n")
	}
	b.WriteString("\n")
	altri := r.Omessi
	for i, v := range r.Voci {
		riga := rigaTesto(v) + "\n"
		if b.Len()+len(riga) > maxTesto {
			altri += len(r.Voci) - i
			break
		}
		b.WriteString(riga)
	}
	if altri > 0 {
		fmt.Fprintf(&b, "… e altri %d\n", altri)
	}
	b.WriteString("\n-- \n" + notePiede(r) + "\n")
	return b.String()
}

// allarmeDaRapporto adatta il rapporto alla forma che l'invio email gia'
// conosce: titolo per l'oggetto, gravita' per il prefisso, sommario per il
// corpo. Niente dettagli: il corpo e' gia' completo. Con soli finding
// risolti l'oggetto comincia con [RISOLTO] invece che con la gravita'.
func allarmeDaRapporto(r rapporto) allarme {
	a := allarme{
		Titolo:   r.Sommario,
		Severita: string(r.PiuGrave),
		Sommario: testoFinding(r),
	}
	if r.soloRisolti() {
		a.Severita = etichettaRisolto
	}
	return a
}
