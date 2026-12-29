package approvals

import (
	"errors"
	"strings"
	"time"

	"go-va-continous-scanner/model"
	"go-va-continous-scanner/services/identita"
	"go-va-continous-scanner/services/notifier"
	"go-va-continous-scanner/services/runctx"
)

// apriPerPolicy crea la richiesta e ritorna l'Attesa.
func (s *Servizio) apriPerPolicy(r RichiestaPolicy) (EsitoPolicy, error) {
	ora := s.now()
	titolo := strings.Join(strings.Fields(r.Titolo), " ")
	if titolo == "" {
		titolo = "Approvazione chiesta dalla policy"
	}
	a := &model.Approval{
		WorkflowID: r.Run.WorkflowID, RunID: r.Run.ID, OriginRunID: r.Run.ID, NodeID: r.NodoID,
		Kind: model.ApprovalKindPolicy, Iterazione: r.Iterazione, Rule: tronca(r.Regola, 64),
		RequestedBy: identita.Codifica(Richiedenti(r.Run.Lancio)),
		Status:      model.ApprovalPending, Title: tronca(titolo, maxTitolo), Message: tronca(r.Motivo, maxMessaggio),
		Summary: troncaByte(r.Riassunto, maxRiassunto), InputHash: r.Impronta,
		ApproverRole: model.RoleOperator, OnTimeout: ScadenzaFallisce,
		ExpiresAt: ora.Add(ScadenzaPolicy).Truncate(time.Second),
		CreatedAt: ora, UpdatedAt: ora,
	}
	if err := s.Store.crea(a); err != nil {
		return EsitoPolicy{}, errors.New("apertura della richiesta di approvazione fallita")
	}
	// Notifica su apertura: non bloccante e non fatale. La riga creata è
	// l'evento (una riga = una notifica: la dedup è gratuita, perché
	// ChiediPerPolicy crea una riga nuova solo quando serve). Si passa una
	// copia dei campi, non il *Approval, che può essere mutato. Un errore
	// resta nel notifier (log), non torna qui: il run va comunque WAITING.
	s.notificaApertura(snapshotPolicy(a, r.Run))
	return EsitoPolicy{ID: a.ID, Stato: a.Status, Scade: a.ExpiresAt}, &Attesa{ID: a.ID, Scade: a.ExpiresAt, NeiCicli: true}
}

// notificaApertura lancia la notifica di apertura in background, se c'è un
// notificatore. Fire-and-forget: l'errore lo gestisce il notifier.
func (s *Servizio) notificaApertura(snap notifier.Snapshot) {
	if s.Notifica == nil {
		return
	}
	go s.Notifica.NotificaApertura(snap)
}

// snapshotPolicy ricava dallo snapshot i campi del messaggio: nessun segreto.
func snapshotPolicy(a *model.Approval, run runctx.Run) notifier.Snapshot {
	return notifier.Snapshot{
		ID:         a.ID,
		RunID:      run.ID,
		WorkflowID: run.WorkflowID,
		Titolo:     a.Title,
		Regola:     a.Rule,
		Motivo:     a.Message,
		Scade:      a.ExpiresAt,
	}
}

// snapshotDaApproval ricava lo snapshot da una riga già persistita (per il
// promemoria, che parte dal controllo periodico).
func snapshotDaApproval(a model.Approval) notifier.Snapshot {
	return notifier.Snapshot{
		ID:         a.ID,
		RunID:      a.RunID,
		WorkflowID: a.WorkflowID,
		Titolo:     a.Title,
		Regola:     a.Rule,
		Motivo:     a.Message,
		Scade:      a.ExpiresAt,
	}
}

// AnnullaPerPolicy chiude la richiesta ancora aperta del nodo nel giro del
// run, se c'è: la policy non chiede più l'approvazione (la regola è stata
// tolta, o ora nega).
func (s *Servizio) AnnullaPerPolicy(runID, nodoID uint, iterazione, motivo string) error {
	if s == nil || s.Store == nil {
		return nil
	}
	return s.Store.annullaPolicyPrima([]uint{runID}, nodoID, iterazione, motivo)
}

// AnnullaPolicyDelRun chiude le richieste della policy ancora aperte di un
// run che si è concluso senza fermarsi in attesa (un altro nodo è fallito):
// una ripresa chiede di nuovo, e una decisione non farebbe proseguire
// niente.
func (s *Servizio) AnnullaPolicyDelRun(runID uint, motivo string) error {
	if s == nil || s.Store == nil {
		return nil
	}
	return s.Store.annullaPolicyRun(runID, motivo)
}

// troncaByte tiene al massimo n byte di s, senza spezzare un carattere.
func troncaByte(s string, n int) string {
	if len(s) <= n {
		return s
	}
	k := n
	for k > 0 && (s[k]&0xC0) == 0x80 {
		k--
	}
	return s[:k] + "…"
}
