package notifier

import (
	"encoding/json"
	"fmt"
	"go-va-continous-scanner/plugins/consegna"
	"strings"
)

// corpoWebhook è il JSON del canale webhook.
func corpoWebhook(m messaggio) []byte {
	payload := map[string]any{
		"type":                 "policy_approval",
		"test":                 m.Prova,
		"reminder":             m.Promemoria,
		"request_id":           m.ID,
		"run":                  m.RunID,
		"workflow":             m.WorkflowID,
		"node":                 m.Nodo,
		"rule":                 m.Regola,
		"reason":               m.Motivo,
		"expires_at":           scadeISO(m.Scade),
		"approver_role":        "operator",
		"requester_can_decide": false,
	}
	if m.Link != "" {
		payload["url"] = m.Link
	}
	b, _ := json.Marshal(payload)
	return b
}

// corpoSlack è il testo per Slack (incoming webhook).
func corpoSlack(m messaggio) []byte {
	var b strings.Builder
	emoji := ":hourglass_flowing_sand:"
	if m.Promemoria {
		emoji = ":alarm_clock:"
	}
	if m.Prova {
		emoji = ":test_tube:"
	}
	fmt.Fprintf(&b, "%s *%s*\n", emoji, m.titolo())
	if m.RunID != 0 {
		fmt.Fprintf(&b, "• Run #%d", m.RunID)
		if m.WorkflowID != 0 {
			fmt.Fprintf(&b, " (workflow #%d)", m.WorkflowID)
		}
		b.WriteString("\n")
	}
	fmt.Fprintf(&b, "• Nodo: %s\n", m.Nodo)
	if m.Regola != "" {
		fmt.Fprintf(&b, "• Regola: `%s`\n", m.Regola)
	}
	if m.Motivo != "" {
		fmt.Fprintf(&b, "• Motivo: %s\n", consegna.Pulisci(m.Motivo))
	}
	fmt.Fprintf(&b, "• Scadenza: %s\n", m.scadeLeggibile())
	fmt.Fprintf(&b, "_%s_\n", testoDecisore)
	if m.Link != "" {
		fmt.Fprintf(&b, "<%s|Apri la richiesta nella console>", m.Link)
	} else if m.ID != 0 {
		fmt.Fprintf(&b, "Richiesta #%d: aprila dalla pagina Approvazioni della console.", m.ID)
	}
	out, _ := json.Marshal(map[string]any{"text": strings.TrimRight(b.String(), "\n")})
	return out
}

// corpoTeams è la Adaptive Card per Microsoft Teams. I campi non fidati
// (nodo, motivo) stanno in TextBlock con wrap, senza markdown attivo sui
// valori; nessuna menzione.
func corpoTeams(m messaggio) []byte {
	fatti := []any{
		map[string]any{"title": "Nodo", "value": m.Nodo},
	}
	if m.RunID != 0 {
		fatti = append(fatti, map[string]any{"title": "Run", "value": etichettaRun(m)})
	}
	if m.Regola != "" {
		fatti = append(fatti, map[string]any{"title": "Regola", "value": m.Regola})
	}
	if m.Motivo != "" {
		fatti = append(fatti, map[string]any{"title": "Motivo", "value": consegna.Tronca(consegna.Pulisci(m.Motivo), 1000)})
	}
	fatti = append(fatti, map[string]any{"title": "Scadenza", "value": m.scadeLeggibile()})

	corpo := []any{
		map[string]any{"type": "TextBlock", "text": m.titolo(), "weight": "Bolder", "size": "Medium", "wrap": true},
		map[string]any{"type": "FactSet", "facts": fatti},
		map[string]any{"type": "TextBlock", "text": testoDecisore, "isSubtle": true, "wrap": true},
	}
	card := map[string]any{
		"$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
		"type":    "AdaptiveCard",
		"version": "1.4",
		"msteams": map[string]any{"width": "Full"},
		"body":    corpo,
	}
	if m.Link != "" {
		card["actions"] = []any{map[string]any{
			"type": "Action.OpenUrl", "title": "Apri nella console", "url": m.Link,
		}}
	}
	out, _ := json.Marshal(map[string]any{
		"type": "message",
		"attachments": []any{map[string]any{
			"contentType": "application/vnd.microsoft.card.adaptive",
			"contentUrl":  nil,
			"content":     card,
		}},
	})
	return out
}

// corpoPagerDuty è l'evento trigger dell'Events API v2. dedup_key stabile per
// ID: un re-invio non duplica l'incidente. routingKey si aggiunge qui, al
// momento dell'invio.
func corpoPagerDuty(m messaggio, routingKey string) []byte {
	dettagli := map[string]any{
		"request_id":           m.ID,
		"run":                  m.RunID,
		"workflow":             m.WorkflowID,
		"node":                 m.Nodo,
		"rule":                 m.Regola,
		"reason":               m.Motivo,
		"approver_role":        "operator",
		"requester_can_decide": false,
		"expires_at":           scadeISO(m.Scade),
	}
	payload := map[string]any{
		"summary":        consegna.Tronca(m.titolo()+" — "+m.Nodo, 1024),
		"source":         "checkmate",
		"severity":       "warning",
		"class":          "policy-approval",
		"custom_details": dettagli,
	}
	ev := map[string]any{
		"routing_key":  routingKey,
		"event_action": "trigger",
		"client":       "checkmate",
		"dedup_key":    dedupKey(m.ID),
		"payload":      payload,
	}
	if m.Link != "" && consegna.LinkSicuro(m.Link) {
		ev["links"] = []any{map[string]any{"href": m.Link, "text": "Apri la richiesta nella console"}}
	}
	b, _ := json.Marshal(ev)
	return b
}

// dedupKey è la dedup_key di PagerDuty: stabile per ID della richiesta.
func dedupKey(id uint) string { return fmt.Sprintf("policy-approval-%d", id) }

// corpoEmailTesto è il corpo di testo dell'email.
func corpoEmailTesto(m messaggio) string {
	var b strings.Builder
	b.WriteString(m.titolo())
	b.WriteString("\n\n")
	if m.Prova {
		b.WriteString("Questo è un messaggio di prova: nessuna richiesta reale è in attesa.\n\n")
	}
	if m.RunID != 0 {
		fmt.Fprintf(&b, "Run:       %s\n", etichettaRun(m))
	}
	fmt.Fprintf(&b, "Nodo:      %s\n", m.Nodo)
	if m.Regola != "" {
		fmt.Fprintf(&b, "Regola:    %s\n", m.Regola)
	}
	if m.Motivo != "" {
		fmt.Fprintf(&b, "Motivo:    %s\n", consegna.PulisciMultiriga(m.Motivo))
	}
	fmt.Fprintf(&b, "Scadenza:  %s\n", m.scadeLeggibile())
	b.WriteString("\n")
	b.WriteString(testoDecisore)
	b.WriteString("\n")
	if m.Link != "" {
		fmt.Fprintf(&b, "\nApri la richiesta: %s\n", m.Link)
	} else if m.ID != 0 {
		fmt.Fprintf(&b, "\nRichiesta #%d: aprila dalla pagina Approvazioni della console.\n", m.ID)
	}
	return b.String()
}
