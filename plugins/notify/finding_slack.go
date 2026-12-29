package main

import (
	"encoding/json"
	"fmt"
	"strings"
	"unicode/utf8"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/consegna"
)

// escapeSlack rende s testo letterale nel mrkdwn di Slack. Slack interpreta
// solo &, < e > come controllo: "<!channel>", "<@U123>" e "<http://x|clic>"
// diventano testo visibile una volta sostituiti con le entita'. In piu' dopo
// ogni "@" va uno spazio di larghezza zero, cosi' un "@channel" scritto in un
// banner non diventa una menzione nemmeno con link_names attivo. Gli a capo
// diventano spazi: un campo e' una riga.
func escapeSlack(s string) string {
	s = consegna.Pulisci(s)
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", "@", "@​")
	return r.Replace(s)
}

func emojiDi(g plugincontract.Severity) string {
	if e := emoji[string(g)]; e != "" {
		return e
	}
	return ":grey_question:"
}

// emojiRisolto marca in Slack i finding risolti e il titolo di un messaggio
// che parla solo di loro.
const emojiRisolto = ":white_check_mark:"

func rigaSlack(v consegna.Voce) string {
	asset := escapeSlack(consegna.Tronca(consegna.Pulisci(v.Asset), maxAssetVoce))
	titolo := escapeSlack(consegna.Tronca(consegna.Pulisci(v.Title), maxTitoloVoce))
	if v.Risolta() {
		return fmt.Sprintf("%s *risolto* _(%s)_ %s — %s", emojiRisolto, v.Severity, dovePorta(v, asset), titolo)
	}
	return fmt.Sprintf("%s *%s* %s — %s", emojiDi(v.Severity), v.Severity, dovePorta(v, asset), titolo)
}

func corpoSlackFinding(r rapporto) []byte {
	var b strings.Builder
	testa := emojiDi(r.PiuGrave)
	if r.soloRisolti() {
		testa = emojiRisolto
	}
	fmt.Fprintf(&b, "%s *%s*\n", testa, escapeSlack(r.Sommario))
	if r.Contesto != nil {
		b.WriteString(escapeSlack(r.Contesto.Titolo+": "+r.Contesto.Sommario) + "\n")
	}
	altri := r.Omessi
	for i, v := range r.Voci {
		riga := rigaSlack(v) + "\n"
		if utf8.RuneCountInString(b.String())+utf8.RuneCountInString(riga) > maxTesto {
			altri += len(r.Voci) - i
			break
		}
		b.WriteString(riga)
	}
	if altri > 0 {
		fmt.Fprintf(&b, "… e altri %d\n", altri)
	}
	b.WriteString("_" + escapeSlack(notePiede(r)) + "_")
	out, _ := json.Marshal(map[string]any{"text": b.String(), "mrkdwn": true})
	return out
}
