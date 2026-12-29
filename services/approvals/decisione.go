package approvals

import (
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode"

	"go-va-continous-scanner/logger"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/services/identita"
)

// Decisore è chi prova a decidere dalla console, come lo riconosce Guard.
type Decisore struct {
	// Ruolo è il ruolo effettivo (middleware.EffectiveRole).
	Ruolo string
	// SSO dice se la richiesta arriva da una sessione SSO; Email è l'email
	// della sessione.
	SSO   bool
	Email string
	// EmailVerificata: l'IdP dice verificata l'email della sessione.
	EmailVerificata bool
	// Nome è come la decisione viene firmata (Approval.DecidedBy).
	Nome string
	// Identita è chi decide (persona, token API o token statico): non
	// decide le richieste della policy dei run che ha lanciato lui, o che
	// ha lanciato un trigger creato da lui (Approval.RequestedBy).
	Identita identita.Identita
}

// DecisioneError spiega perché una decisione non è ammessa. Vietata: chi
// decide non ha il permesso (403); altrimenti la richiesta non è più
// decidibile (409).
type DecisioneError struct {
	Vietata bool
	Motivo  string
}

func (e *DecisioneError) Error() string { return e.Motivo }

// PuoDecidere dice se d può decidere ora la richiesta: nil se sì, altrimenti
// un *DecisioneError con il motivo. La console lo usa per mostrare o no i
// pulsanti; la decisione lo ricontrolla.
func (s *Servizio) PuoDecidere(a *model.Approval, d Decisore) error { return s.puoDecidere(a, d) }

// puoDecidere controlla stato, scadenza e permessi.
func (s *Servizio) puoDecidere(a *model.Approval, d Decisore) error {
	if err := decidibile(a, s.now()); err != nil {
		return err
	}
	switch d.Ruolo {
	case model.RoleAdmin:
	case model.RoleOperator:
		if a.ApproverRole == model.RoleAdmin {
			return &DecisioneError{Vietata: true, Motivo: "questa richiesta la decide solo un amministratore"}
		}
	default:
		return &DecisioneError{Vietata: true, Motivo: fmt.Sprintf("il ruolo %s non decide le approvazioni", d.Ruolo)}
	}
	if a.RequestedBy != "" && identita.Fra(identita.Decodifica(a.RequestedBy), d.Identita) {
		// Niente auto-approvazione: la regola chiede che sia un'altra
		// persona a decidere sul nodo che chi lancia vuole far partire.
		motivo := "chi ha lanciato il run (o un run che questo riprende, o creato il trigger o il token API che l'ha lanciato) non decide la richiesta che la policy ha aperto per il suo nodo: serve un'altra persona"
		if d.Identita.Tipo == identita.Token {
			motivo = "il run è stato lanciato con un token statico (API_TOKEN o ADMIN_TOKEN), o con un token API creato da uno di loro, e i token statici non hanno nome: la richiesta della policy la decide una persona entrata con SSO o un token API"
		}
		return &DecisioneError{Vietata: true, Motivo: motivo}
	}
	if elenco := approvatori(a); len(elenco) > 0 {
		if !d.SSO || !slices.Contains(elenco, strings.ToLower(strings.TrimSpace(d.Email))) {
			return &DecisioneError{Vietata: true, Motivo: "questa richiesta la decidono solo le persone indicate nel nodo, entrate con SSO"}
		}
		if !d.EmailVerificata {
			return &DecisioneError{Vietata: true, Motivo: "la tua email non risulta verificata dall'identity provider: non vale come approvatore indicato nel nodo"}
		}
	}
	return nil
}

// decidibile dice se la richiesta è ancora aperta e nei tempi.
func decidibile(a *model.Approval, ora time.Time) error {
	switch a.Status {
	case model.ApprovalPending:
	case model.ApprovalCancelled:
		return &DecisioneError{Motivo: "la richiesta è stata annullata: " + a.Comment}
	default:
		return &DecisioneError{Motivo: fmt.Sprintf("la richiesta è già stata decisa: %s", a.Status)}
	}
	if !ora.Before(a.ExpiresAt) {
		return &DecisioneError{Motivo: "la richiesta è scaduta"}
	}
	return nil
}

// pulisciCommento tiene il commento su una riga per paragrafo, senza
// caratteri di controllo, entro maxCommento.
func pulisciCommento(s string) string {
	s = strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' {
			return r
		}
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, strings.TrimSpace(s))
	return tronca(s, maxCommento)
}

// RichiestaError è una decisione malformata (400).
type RichiestaError struct{ Motivo string }

func (e *RichiestaError) Error() string { return e.Motivo }

// esitoDa traduce la decisione chiesta dall'API.
func esitoDa(decisione string) (model.ApprovalStatus, error) {
	switch strings.ToLower(strings.TrimSpace(decisione)) {
	case "approve", "approved":
		return model.ApprovalApproved, nil
	case "reject", "rejected":
		return model.ApprovalRejected, nil
	}
	return "", &RichiestaError{fmt.Sprintf("decisione %q non valida: approve o reject", tronca(decisione, 20))}
}

// Decidi registra la decisione presa dalla console e fa proseguire il run.
func (s *Servizio) Decidi(id uint, decisione string, d Decisore, commento string) (*model.Approval, error) {
	esito, err := esitoDa(decisione)
	if err != nil {
		return nil, err
	}
	a, err := s.Store.Get(id)
	if err != nil {
		return nil, err
	}
	if err := s.puoDecidere(a, d); err != nil {
		return nil, err
	}
	nome := strings.TrimSpace(d.Nome)
	if nome == "" {
		nome = "console"
	}
	return s.registra(a, esito, tronca(nome, 320), ViaConsole, pulisciCommento(commento))
}

// registra applica la decisione una volta sola e avvia la prosecuzione.
func (s *Servizio) registra(a *model.Approval, esito model.ApprovalStatus, da, via, commento string) (*model.Approval, error) {
	ok, err := s.Store.decidi(a.ID, esito, da, via, commento, via != ViaScadenza)
	if err != nil {
		return nil, err
	}
	if !ok {
		// Qualcun altro (o la scadenza) è arrivato prima.
		if b, err := s.Store.Get(a.ID); err == nil {
			if e := decidibile(b, s.now()); e != nil {
				return nil, e
			}
		}
		return nil, &DecisioneError{Motivo: "la richiesta non è più aperta"}
	}
	b, err := s.Store.Get(a.ID)
	if err != nil {
		return nil, err
	}
	logger.LogInfo(fmt.Sprintf("approvazione %d: %s da %s (%s), run %d", b.ID, b.Status, b.DecidedBy, b.DecidedVia, b.RunID))
	s.avvia(b.RunID)
	return b, nil
}
