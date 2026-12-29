package approvals

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/mail"
	"strings"
	"time"
	"unicode/utf8"

	"go-va-continous-scanner/model"
)

// Limiti della config.
const (
	maxTitolo         = 200
	maxMessaggio      = 2000
	maxApprovatori    = 50
	maxEmail          = 320
	DefaultTimeoutOre = 72
	MaxTimeoutOre     = 720
	titoloDefault     = "Approvazione richiesta"
)

// Esiti della scadenza.
const (
	ScadenzaRifiuta  = "reject"
	ScadenzaFallisce = "fail"
)

// Config è la config del nodo.
type Config struct {
	Title        string   `json:"title"`
	Message      string   `json:"message"`
	ApproverRole string   `json:"approver_role"`
	Approvers    []string `json:"approvers"`
	TimeoutHours int      `json:"timeout_hours"`
	OnTimeout    string   `json:"on_timeout"`
	SignedLinks  bool     `json:"signed_links"`
}

// impostazioni è la config validata e normalizzata.
type impostazioni struct {
	titolo, messaggio string
	ruolo             string
	approvatori       []string
	scadenza          time.Duration
	allaScadenza      string
	linkFirmati       bool
}

// parseConfig decodifica e valida la config, rifiutando i campi sconosciuti.
func parseConfig(raw json.RawMessage) (impostazioni, error) {
	var c Config
	if t := bytes.TrimSpace(raw); len(t) > 0 && string(t) != "null" {
		dec := json.NewDecoder(bytes.NewReader(t))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&c); err != nil {
			return impostazioni{}, fmt.Errorf("config non valida: %w", err)
		}
	}
	imp := impostazioni{
		titolo:      strings.TrimSpace(c.Title),
		messaggio:   strings.TrimSpace(c.Message),
		linkFirmati: c.SignedLinks,
	}
	if imp.titolo == "" {
		imp.titolo = titoloDefault
	}
	if utf8.RuneCountInString(imp.titolo) > maxTitolo || strings.ContainsAny(imp.titolo, "\r\n") {
		return imp, fmt.Errorf("title: al massimo %d caratteri, su una riga", maxTitolo)
	}
	if utf8.RuneCountInString(imp.messaggio) > maxMessaggio {
		return imp, fmt.Errorf("message: al massimo %d caratteri", maxMessaggio)
	}

	switch r := strings.ToLower(strings.TrimSpace(c.ApproverRole)); r {
	case "", model.RoleOperator:
		imp.ruolo = model.RoleOperator
	case model.RoleAdmin:
		imp.ruolo = model.RoleAdmin
	default:
		return imp, fmt.Errorf("approver_role %q non valido: operator o admin (il ruolo viewer non decide)", tronca(c.ApproverRole, 30))
	}

	if len(c.Approvers) > maxApprovatori {
		return imp, fmt.Errorf("approvers: al massimo %d email", maxApprovatori)
	}
	visti := map[string]bool{}
	for _, e := range c.Approvers {
		e = strings.ToLower(strings.TrimSpace(e))
		if e == "" || len(e) > maxEmail {
			return imp, fmt.Errorf("approvers: email vuota o oltre %d caratteri", maxEmail)
		}
		if a, err := mail.ParseAddress(e); err != nil || a.Address != e {
			return imp, fmt.Errorf("approvers: %q non è un indirizzo email", tronca(e, 60))
		}
		if !visti[e] {
			visti[e] = true
			imp.approvatori = append(imp.approvatori, e)
		}
	}
	// Un link firmato decide per chiunque lo abbia: con un elenco di
	// persone ammesse non saprebbe chi l'ha usato.
	if len(imp.approvatori) > 0 && imp.linkFirmati {
		return imp, fmt.Errorf("approvers e signed_links si escludono: un link firmato vale per chiunque lo riceva, quindi non può limitare la decisione alle persone elencate")
	}

	ore := c.TimeoutHours
	switch {
	case ore == 0:
		ore = DefaultTimeoutOre
	case ore < 1 || ore > MaxTimeoutOre:
		return imp, fmt.Errorf("timeout_hours %d fuori scala (1-%d)", c.TimeoutHours, MaxTimeoutOre)
	}
	imp.scadenza = time.Duration(ore) * time.Hour

	switch s := strings.ToLower(strings.TrimSpace(c.OnTimeout)); s {
	case "", ScadenzaRifiuta:
		imp.allaScadenza = ScadenzaRifiuta
	case ScadenzaFallisce:
		imp.allaScadenza = ScadenzaFallisce
	default:
		return imp, fmt.Errorf("on_timeout %q non valido: reject o fail", tronca(c.OnTimeout, 30))
	}
	return imp, nil
}

func tronca(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	return string([]rune(s)[:n]) + "…"
}
