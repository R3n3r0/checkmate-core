package approvals

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/services/runctx"
)

// maxRiassunto è il massimo, in byte, del riassunto dei dati in ingresso
// salvato con la richiesta.
const maxRiassunto = 4096

func (e *Executor) esegui(ctx context.Context, in plugincontract.Input) (plugincontract.Output, error) {
	imp, err := parseConfig(in.Config)
	if err != nil {
		return plugincontract.Output{}, err
	}
	s := e.Servizio
	if s == nil || s.Store == nil {
		return plugincontract.Output{}, errors.New("approvazioni non disponibili in questo server")
	}
	run, ok := runctx.RunDi(ctx)
	nodo, ok2 := runctx.NodoDi(ctx)
	if !ok || !ok2 {
		return plugincontract.Output{}, errors.New("approval-gate gira solo dentro un run di workflow: non si esegue da solo")
	}
	if nodo.Iterazione != "" {
		return plugincontract.Output{}, errors.New("il nodo non può stare dentro un ciclo: mette in attesa il run intero, mettilo prima dell'iteratore o dopo collect")
	}
	if err := ctx.Err(); err != nil {
		return plugincontract.Output{}, err
	}

	a, err := s.Store.ultima(run.Catena, nodo.ID)
	if err != nil {
		// Il messaggio del database resta nel log dell'host.
		return plugincontract.Output{}, errors.New("lettura delle richieste di approvazione fallita")
	}
	ora := s.now()
	if a != nil && a.Status == model.ApprovalPending && !ora.Before(a.ExpiresAt) {
		// Scaduta ma non ancora chiusa dal controllo periodico: la chiude il
		// nodo. Se qualcuno ha deciso nello stesso istante vince lui.
		if _, err := s.Store.decidi(a.ID, model.ApprovalExpired, "scadenza", ViaScadenza, "", false); err != nil {
			return plugincontract.Output{}, errors.New("chiusura della richiesta scaduta fallita")
		}
		if a, err = s.Store.Get(a.ID); err != nil {
			return plugincontract.Output{}, errors.New("lettura della richiesta di approvazione fallita")
		}
	}

	// La decisione vale per i dati su cui si è deciso: se il nodo si
	// riesegue con un ingresso diverso (una ripresa che ha rieseguito i
	// nodi a monte), la richiesta vecchia non lo copre e se ne apre una
	// nuova. Senza questo controllo un'approvazione data per un piano
	// farebbe passare su approved un piano diverso.
	impronta, err := improntaIngresso(in.Data[PortIn])
	if err != nil {
		return plugincontract.Output{}, err
	}
	if a != nil && a.InputHash != impronta {
		if a.Status == model.ApprovalPending {
			if err := s.Store.annulla(a.ID, "i dati da approvare sono cambiati: aperta una richiesta nuova"); err != nil {
				return plugincontract.Output{}, errors.New("annullamento della richiesta di approvazione fallito")
			}
		}
		a = nil
	}

	switch {
	case a == nil:
		return e.apri(run, nodo, imp, in, impronta)
	case a.Status == model.ApprovalPending:
		// Ancora aperta: il run torna in attesa sulla stessa richiesta, senza
		// notificarla di nuovo. Dopo una ripresa la richiesta passa al run
		// nuovo, che è quello da far proseguire.
		if a.RunID != run.ID {
			if err := s.Store.sposta(a.ID, run.ID); err != nil {
				return plugincontract.Output{}, errors.New("aggiornamento della richiesta di approvazione fallito")
			}
		}
		render, _ := json.Marshal(map[string]any{"text": fmt.Sprintf("In attesa della decisione sulla richiesta %d (%s).", a.ID, a.Title)})
		return plugincontract.Output{Data: map[string]any{}, Render: render}, &Attesa{ID: a.ID, Scade: a.ExpiresAt}
	default:
		return esitoDecisione(a, in)
	}
}

// apri crea la richiesta e mette il run in attesa, con la richiesta su
// pending.
func (e *Executor) apri(run runctx.Run, nodo runctx.Nodo, imp impostazioni, in plugincontract.Input, impronta string) (plugincontract.Output, error) {
	s := e.Servizio
	ora := s.now()
	a := &model.Approval{
		WorkflowID: run.WorkflowID, RunID: run.ID, OriginRunID: run.ID, NodeID: nodo.ID,
		Status: model.ApprovalPending, Title: imp.titolo, Message: imp.messaggio,
		Summary:      riassunto(in.Data[PortIn]),
		InputHash:    impronta,
		ApproverRole: imp.ruolo, SignedLinks: imp.linkFirmati, OnTimeout: imp.allaScadenza,
		ExpiresAt: ora.Add(imp.scadenza).Truncate(time.Second),
		CreatedAt: ora, UpdatedAt: ora,
	}
	if len(imp.approvatori) > 0 {
		b, _ := json.Marshal(imp.approvatori)
		a.Approvers = string(b)
	}
	var nonce string
	var firma Firma
	if imp.linkFirmati {
		if s.BaseURL == "" {
			return plugincontract.Output{}, fmt.Errorf("signed_links richiede %s: senza l'indirizzo pubblico della console i link non si possono comporre", EnvPublicURL)
		}
		var err error
		if firma, err = s.firma(); err != nil {
			return plugincontract.Output{}, errors.New("chiave di firma dei link non disponibile: controlla CHECKMATE_SECRET_KEY o secret.key")
		}
		var hash string
		if nonce, hash, err = nuovoNonce(); err != nil {
			return plugincontract.Output{}, err
		}
		a.NonceHash = hash
	}
	if err := s.Store.crea(a); err != nil {
		return plugincontract.Output{}, errors.New("apertura della richiesta di approvazione fallita")
	}

	console := s.linkConsole(a.ID)
	azioni := []map[string]any{{"title": "Apri nella console", "url": console}}
	dettagli := map[string]any{
		"approval_id": a.ID, "workflow_id": a.WorkflowID, "run_id": a.RunID, "node_id": a.NodeID,
		"expires_at": a.ExpiresAt.UTC().Format(time.RFC3339), "approver_role": a.ApproverRole,
		"signed_links": a.SignedLinks, "on_timeout": a.OnTimeout, "console_url": console,
	}
	if len(imp.approvatori) > 0 {
		dettagli["approvers"] = imp.approvatori
	}
	if imp.linkFirmati {
		si, err := firma.Token(a.ID, model.ApprovalApproved, a.ExpiresAt, nonce)
		if err != nil {
			return plugincontract.Output{}, err
		}
		no, err := firma.Token(a.ID, model.ApprovalRejected, a.ExpiresAt, nonce)
		if err != nil {
			return plugincontract.Output{}, err
		}
		// I link vanno a notify, che li consegna, ma non restano nel
		// database: il run li maschera negli output salvati.
		run.Segreti.Registra(si)
		run.Segreti.Registra(no)
		azioni = append(azioni,
			map[string]any{"title": "Approva", "url": s.linkFirmato(si)},
			map[string]any{"title": "Rifiuta", "url": s.linkFirmato(no)})
	}

	chi := "un operator o un admin"
	if a.ApproverRole == model.RoleAdmin {
		chi = "un admin"
	}
	if len(imp.approvatori) > 0 {
		chi += " fra " + strings.Join(imp.approvatori, ", ")
	}
	sommario := fmt.Sprintf("%sDecide %s entro il %s UTC.", conCapo(imp.messaggio), chi, a.ExpiresAt.UTC().Format("2006-01-02 15:04"))
	// I link vanno anche nel testo: notify consegna titolo e sommario su
	// ogni canale (Slack, Teams, email), le azioni no.
	for _, az := range azioni {
		sommario += fmt.Sprintf("\n%s: %s", az["title"], az["url"])
	}
	titolo := a.Title
	if titolo != titoloDefault {
		titolo = titoloDefault + ": " + titolo
	}
	richiesta := map[string]any{
		"title": titolo, "severity": "info",
		"summary": sommario, "fingerprint": fmt.Sprintf("approval-%d", a.ID),
		"actions": azioni, "details": dettagli,
	}
	render, _ := json.Marshal(map[string]any{"text": fmt.Sprintf("Richiesta di approvazione %d aperta: %s. %s", a.ID, a.Title, sommario)})
	return plugincontract.Output{Data: map[string]any{PortPending: richiesta}, Render: render},
		&Attesa{ID: a.ID, Scade: a.ExpiresAt}
}

func conCapo(s string) string {
	if s == "" {
		return ""
	}
	return s + "\n"
}
