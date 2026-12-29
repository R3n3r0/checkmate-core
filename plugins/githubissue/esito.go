package main

import "go-va-continous-scanner/plugins/consegna"

const (
	azCreato        = "created"
	azAggiornato    = "updated"
	azCommentato    = "commented"
	azRiaperto      = "reopened"
	azInvariato     = "unchanged"
	azSaltato       = "skipped"
	azErrore        = "error"
	azSarebbeCreato = "would_create"
	azSarebbeAgg    = "would_update"
	azSarebbeComm   = "would_comment"
	azSarebbeRiap   = "would_reopen"
)

// esitoIssue e' un elemento dell'uscita issues.
type esitoIssue struct {
	Action      string `json:"action"`
	Issue       int    `json:"issue,omitempty"`
	URL         string `json:"url,omitempty"`
	Fingerprint string `json:"fingerprint"`
	Label       string `json:"label"`
	Asset       string `json:"asset"`
	Kind        string `json:"kind"`
	Key         string `json:"key"`
	Severity    string `json:"severity"`
	Title       string `json:"title"`
	Reason      string `json:"reason,omitempty"`
}

func nuovoEsito(v consegna.Voce, azione string, n int, motivo string) esitoIssue {
	return esitoIssue{
		Action: azione, Issue: n, Fingerprint: v.Impronta, Label: consegna.Etichetta(v.Impronta),
		Asset: v.Asset, Kind: v.Kind, Key: v.Key, Severity: string(v.Severity), Title: v.Title, Reason: motivo,
	}
}
