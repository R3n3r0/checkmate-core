package notifier

import (
	"fmt"
	"math"
	"time"

	"go-va-continous-scanner/plugins/consegna"
)

// Testo fisso su chi decide: lo stesso per tutti i canali. Non si incorpora
// l'identità di chi ha lanciato il run (RequestedBy): è PII inutile nel
// messaggio, basta enunciare la regola.
const testoDecisore = "Decide un utente con ruolo operator (o admin) dalla console. " +
	"Chi ha lanciato il run non può decidere (niente auto-approvazione)."

// messaggio sono i campi già pronti per la resa, ricavati da uno Snapshot.
// Nessun segreto.
type messaggio struct {
	// Prova dice che è un messaggio di prova (non una richiesta reale);
	// Promemoria che è il promemoria prima della scadenza.
	Prova      bool
	Promemoria bool

	ID         uint
	RunID      uint
	WorkflowID uint
	Nodo       string
	Regola     string
	Motivo     string
	Scade      time.Time
	ScadeTesto string // "tra 71 ore", vuoto se è già scaduta o manca la data
	// Link alla pagina Approvazioni, vuoto se BaseURL non è impostata.
	Link string
}

// componi ricava il messaggio dallo snapshot.
func (n *Notifier) componi(snap Snapshot, ev evento) messaggio {
	m := messaggio{
		Prova:      ev == eventoProva,
		Promemoria: ev == eventoPromemoria,
		ID:         snap.ID,
		RunID:      snap.RunID,
		WorkflowID: snap.WorkflowID,
		Nodo:       consegna.Pulisci(snap.Titolo),
		Regola:     consegna.Pulisci(snap.Regola),
		Motivo:     consegna.PulisciMultiriga(snap.Motivo),
		Scade:      snap.Scade,
	}
	if m.Nodo == "" {
		m.Nodo = "nodo della policy"
	}
	if !snap.Scade.IsZero() {
		if d := snap.Scade.Sub(n.ora()); d > 0 {
			m.ScadeTesto = "tra " + durataUmana(d)
		}
	}
	if n.BaseURL != "" && snap.ID != 0 {
		m.Link = fmt.Sprintf("%s/approvals?id=%d", n.BaseURL, snap.ID)
	}
	return m
}

// titolo è la prima riga: distingue prova e promemoria.
func (m messaggio) titolo() string {
	switch {
	case m.Prova:
		return "Prova di notifica delle approvazioni"
	case m.Promemoria:
		return "Promemoria: richiesta di approvazione in scadenza"
	default:
		return "Richiesta di approvazione della policy in attesa"
	}
}

// oggettoEmail è l'oggetto dell'email.
func (m messaggio) oggettoEmail() string {
	if m.Prova {
		return "[Approvazione] Prova di notifica"
	}
	prefisso := "[Approvazione]"
	if m.Promemoria {
		prefisso = "[Approvazione · promemoria]"
	}
	return fmt.Sprintf("%s Policy: %s in attesa", prefisso, consegna.Tronca(m.Nodo, 120))
}

// scadeLeggibile è la scadenza in forma leggibile, con l'anticipo se c'è.
func (m messaggio) scadeLeggibile() string {
	if m.Scade.IsZero() {
		return "non indicata"
	}
	s := m.Scade.Format("2006-01-02 15:04 MST")
	if m.ScadeTesto != "" {
		s += " (" + m.ScadeTesto + ")"
	}
	return s
}

// etichettaRun è "#<run> (workflow #<wf>)".
func etichettaRun(m messaggio) string {
	s := fmt.Sprintf("#%d", m.RunID)
	if m.WorkflowID != 0 {
		s += fmt.Sprintf(" (workflow #%d)", m.WorkflowID)
	}
	return s
}

// scadeISO è la scadenza in RFC 3339, vuota se non c'è.
func scadeISO(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

// durataUmana riduce d a un testo corto: "2 giorni", "71 ore", "45 minuti".
func durataUmana(d time.Duration) string {
	switch {
	case d >= 48*time.Hour:
		return fmt.Sprintf("%d giorni", int(math.Round(d.Hours()/24)))
	case d >= time.Hour:
		return fmt.Sprintf("%d ore", int(math.Round(d.Hours())))
	case d >= time.Minute:
		return fmt.Sprintf("%d minuti", int(math.Round(d.Minutes())))
	default:
		return "meno di un minuto"
	}
}
