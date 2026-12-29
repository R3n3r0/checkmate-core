package main

// Microsoft Teams. Il messaggio e' una Adaptive Card dentro un "message" con
// un allegato: e' la forma che accettano sia i webhook di Workflows (Power
// Automate, "Post to a channel when a webhook request is received") sia i
// vecchi incoming webhook dei connettori di Office 365.
//
// I campi non fidati (asset, titoli, sommari) finiscono solo in TextRun
// dentro RichTextBlock: a differenza di TextBlock, un TextRun non interpreta
// il Markdown, quindi un titolo con "[clicca](http://attaccante)" o
// "**urgente**" resta testo. Le menzioni in Teams richiedono entita'
// esplicite nel payload, che qui non si mettono mai: un "@canale" in un
// banner e' solo testo.

import (
	"encoding/json"
	"fmt"
	"strings"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/consegna"
)

// maxCardTeams e' il tetto del payload. Teams rifiuta i messaggi oltre circa
// 28 KB: ci si ferma prima e si dice quanti finding mancano.
const maxCardTeams = 24 << 10

// coloreTeams traduce la gravita' nei colori semantici delle Adaptive Card.
func coloreTeams(g string) string {
	switch plugincontract.Severity(strings.ToLower(g)) {
	case plugincontract.SeverityCritical, plugincontract.SeverityHigh:
		return "Attention"
	case plugincontract.SeverityMedium:
		return "Warning"
	case plugincontract.SeverityLow:
		return "Accent"
	}
	return "Default"
}

// pezzo e' un TextRun: testo letterale, mai Markdown.
func pezzo(testo string, grassetto bool, colore string) map[string]any {
	p := map[string]any{"type": "TextRun", "text": testo}
	if grassetto {
		p["weight"] = "Bolder"
	}
	if colore != "" && colore != "Default" {
		p["color"] = colore
	}
	return p
}

// riga e' un RichTextBlock fatto di TextRun.
func riga(pezzi ...map[string]any) map[string]any {
	in := make([]any, 0, len(pezzi))
	for _, p := range pezzi {
		if t, _ := p["text"].(string); t == "" {
			continue
		}
		in = append(in, p)
	}
	return map[string]any{"type": "RichTextBlock", "inlines": in}
}

// rigaPiccola e' una riga di note, attenuata.
func rigaPiccola(testo string) map[string]any {
	p := pezzo(testo, false, "")
	p["isSubtle"] = true
	p["size"] = "Small"
	return riga(p)
}

// busta avvolge il corpo della card nel messaggio che Teams si aspetta.
func busta(corpo []any) []byte {
	card := map[string]any{
		"$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
		"type":    "AdaptiveCard",
		"version": "1.4",
		"msteams": map[string]any{"width": "Full"},
		"body":    corpo,
	}
	b, _ := json.Marshal(map[string]any{
		"type": "message",
		"attachments": []any{map[string]any{
			"contentType": "application/vnd.microsoft.card.adaptive",
			"contentUrl":  nil,
			"content":     card,
		}},
	})
	return b
}

func intestazione(testo, gravita string) map[string]any {
	p := pezzo(testo, true, coloreTeams(gravita))
	p["size"] = "Medium"
	return riga(p)
}

// corpoTeams e' la card dell'allarme: titolo colorato per gravita',
// sommario, impronta.
func corpoTeams(a allarme) []byte {
	titolo := consegna.Tronca(consegna.Pulisci(a.Titolo), maxTitoloVoce)
	corpo := []any{
		intestazione(fmt.Sprintf("%s (%s)", titolo, consegna.Pulisci(a.Severita)), a.Severita),
		riga(pezzo(consegna.Tronca(consegna.PulisciMultiriga(a.Sommario), maxTesto/2), false, "")),
	}
	if a.Impronta != "" {
		corpo = append(corpo, rigaPiccola("impronta: "+consegna.Tronca(consegna.Pulisci(a.Impronta), 100)))
	}
	return busta(corpo)
}

// rigaTeams e' la riga di un finding: gravita' colorata, poi asset, porta e
// titolo.
func rigaTeams(v consegna.Voce) map[string]any {
	asset := consegna.Tronca(consegna.Pulisci(v.Asset), maxAssetVoce)
	titolo := consegna.Tronca(consegna.Pulisci(v.Title), maxTitoloVoce)
	colore := coloreTeams(string(v.Severity))
	if v.Risolta() {
		colore = coloreRisolto
	}
	return riga(
		pezzo(gravitaRiga(v), true, colore),
		pezzo(" "+dovePorta(v, asset)+" — "+titolo, false, ""),
	)
}

// coloreRisolto e' il colore dei finding risolti: un fatto buono, non un
// allarme.
const coloreRisolto = "Good"

// corpoTeamsFinding e' la card del riepilogo dei finding. Le righe che
// porterebbero la card oltre maxCardTeams finiscono fra gli "altri".
func corpoTeamsFinding(r rapporto) []byte {
	testa := intestazione(r.Sommario, string(r.PiuGrave))
	if r.soloRisolti() {
		p := pezzo(r.Sommario, true, coloreRisolto)
		p["size"] = "Medium"
		testa = riga(p)
	}
	corpo := []any{testa}
	if r.Contesto != nil {
		corpo = append(corpo, riga(pezzo(consegna.Tronca(consegna.Pulisci(r.Contesto.Titolo+": "+r.Contesto.Sommario), 500), false, "")))
	}
	dimensione := len(busta(corpo)) + 512 // margine per resto e piede
	altri := r.Omessi
	for i, v := range r.Voci {
		el := rigaTeams(v)
		b, _ := json.Marshal(el)
		if dimensione+len(b)+1 > maxCardTeams {
			altri += len(r.Voci) - i
			break
		}
		dimensione += len(b) + 1
		corpo = append(corpo, el)
	}
	if altri > 0 {
		corpo = append(corpo, riga(pezzo(fmt.Sprintf("… e altri %d", altri), false, "")))
	}
	corpo = append(corpo, rigaPiccola(notePiede(r)))
	return busta(corpo)
}
