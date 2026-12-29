package approvals

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"
	"unicode/utf8"

	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"
)

// esitoDecisione emette la decisione presa.
func esitoDecisione(a *model.Approval, in plugincontract.Input) (plugincontract.Output, error) {
	dec := map[string]any{
		"approval_id": a.ID, "title": a.Title, "status": string(a.Status),
		"decided_by": a.DecidedBy, "decided_via": a.DecidedVia, "comment": a.Comment,
	}
	if a.DecidedAt != nil {
		dec["decided_at"] = a.DecidedAt.UTC().Format(time.RFC3339)
	}
	valore := in.Data[PortIn]
	if valore == nil {
		valore = dec
	}
	dati := map[string]any{PortDecision: dec}
	var testo string
	switch a.Status {
	case model.ApprovalApproved:
		dati[PortApproved] = valore
		testo = fmt.Sprintf("Richiesta %d approvata da %s.", a.ID, a.DecidedBy)
	case model.ApprovalRejected:
		dati[PortRejected] = valore
		testo = fmt.Sprintf("Richiesta %d rifiutata da %s.", a.ID, a.DecidedBy)
	case model.ApprovalExpired:
		if a.OnTimeout == ScadenzaFallisce {
			return plugincontract.Output{}, fmt.Errorf("la richiesta di approvazione %d è scaduta senza decisione (on_timeout fail)", a.ID)
		}
		dati[PortRejected] = valore
		testo = fmt.Sprintf("Richiesta %d scaduta senza decisione: trattata come rifiuto.", a.ID)
	default:
		return plugincontract.Output{}, fmt.Errorf("richiesta di approvazione %d in uno stato inatteso: %s", a.ID, a.Status)
	}
	if a.Comment != "" {
		testo += " Commento: " + a.Comment
	}
	render, _ := json.Marshal(map[string]any{"text": testo})
	return plugincontract.Output{Data: dati, Render: render}, nil
}

// improntaIngresso è lo sha256 del JSON canonico di v: passato da un giro
// di decodifica, così un valore appena uscito da un plugin e lo stesso
// valore riletto dagli esiti salvati (Prosegui) hanno la stessa impronta.
func improntaIngresso(v any) (string, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return "", errors.New("dati in ingresso non serializzabili: non si possono legare a un'approvazione")
	}
	var g any
	if err := json.Unmarshal(b, &g); err != nil {
		return "", errors.New("dati in ingresso non serializzabili: non si possono legare a un'approvazione")
	}
	if b, err = json.Marshal(g); err != nil {
		return "", errors.New("dati in ingresso non serializzabili: non si possono legare a un'approvazione")
	}
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:]), nil
}

// riassunto è il JSON dei dati in ingresso, troncato a maxRiassunto.
func riassunto(v any) string {
	if v == nil {
		return ""
	}
	b, err := json.Marshal(v)
	if err != nil {
		return ""
	}
	s := string(b)
	if len(s) <= maxRiassunto {
		return s
	}
	n := maxRiassunto
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n] + "…"
}
