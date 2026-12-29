package approvals

import (
	"fmt"
	"strings"

	"go-va-continous-scanner/model"
)

// linkConsole è il link alla richiesta nella console.
func (s *Servizio) linkConsole(id uint) string {
	return fmt.Sprintf("%s/approvals?id=%d", s.BaseURL, id)
}

// linkFirmato è il link che decide senza login.
func (s *Servizio) linkFirmato(token string) string {
	return s.BaseURL + "/approve#t=" + token
}

// LinkLetto è ciò che un link firmato dice della sua richiesta.
type LinkLetto struct {
	Approval  *model.Approval
	Decisione model.ApprovalStatus
}

// LeggiLink verifica un link firmato e ritorna la richiesta e la decisione
// che il link prende. Non decide nulla.
func (s *Servizio) LeggiLink(token string) (*LinkLetto, error) {
	f, err := s.firma()
	if err != nil {
		return nil, ErrTokenNonValido
	}
	t, err := f.Verifica(strings.TrimSpace(token), s.now())
	if err != nil {
		return nil, err
	}
	a, err := s.Store.Get(t.id)
	if err != nil {
		return nil, ErrTokenNonValido
	}
	if !a.SignedLinks || !nonceUguale(t.nonce, a.NonceHash) || a.ExpiresAt.Unix() != t.scade.Unix() {
		return nil, ErrTokenNonValido
	}
	return &LinkLetto{Approval: a, Decisione: t.decisione}, nil
}

// DecidiConLink applica la decisione di un link firmato.
func (s *Servizio) DecidiConLink(token, commento string) (*model.Approval, error) {
	l, err := s.LeggiLink(token)
	if err != nil {
		return nil, err
	}
	if err := decidibile(l.Approval, s.now()); err != nil {
		return nil, err
	}
	return s.registra(l.Approval, l.Decisione, "link firmato", ViaLink, pulisciCommento(commento))
}
