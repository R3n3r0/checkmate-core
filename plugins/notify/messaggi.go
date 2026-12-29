package main

import (
	"encoding/json"
	"fmt"
	"strings"
)

func corpoWebhook(a allarme) []byte {
	b, _ := json.Marshal(map[string]any{
		"title":       a.Titolo,
		"severity":    a.Severita,
		"summary":     a.Sommario,
		"fingerprint": a.Impronta,
		"details":     a.Dettagli,
	})
	return b
}

// emoji da' allo stacco visivo in chat lo stesso significato della severita':
// in un canale affollato il colore e' l'unica cosa che si legge davvero.
var emoji = map[string]string{
	"info": ":information_source:", "low": ":white_circle:", "medium": ":large_yellow_circle:",
	"high": ":red_circle:", "critical": ":rotating_light:",
}

func corpoSlack(a allarme) []byte {
	e := emoji[strings.ToLower(a.Severita)]
	if e == "" {
		e = ":grey_question:"
	}
	testo := fmt.Sprintf("%s *%s* _(%s)_\n%s", e, a.Titolo, a.Severita, a.Sommario)
	if a.Impronta != "" {
		testo += fmt.Sprintf("\n`%s`", a.Impronta)
	}
	b, _ := json.Marshal(map[string]any{"text": testo})
	return b
}
