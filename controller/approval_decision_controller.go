package controller

import (
	"errors"
	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/model"
	"net/http"

	"github.com/gin-gonic/gin"
)

// DecideApproval approva o rifiuta una richiesta. Il run prosegue in
// background: la risposta arriva subito, con la richiesta decisa. 403 se chi
// chiede non può decidere (ruolo, elenco delle persone), 409 se la richiesta
// non è più aperta.
// @Summary Decidi una richiesta di approvazione
// @Tags approvals
// @Accept json
// @Produce json
// @Param id path int true "ID richiesta"
// @Param body body dto.ApprovalDecisionRequest true "decisione"
// @Success 200 {object} dto.ApprovalDTO
// @Failure 403 {object} map[string]string
// @Failure 409 {object} map[string]string
// @Router /approvals/{id}/decision [post]
func (a *ApprovalController) DecideApproval(c *gin.Context) {
	id, ok := approvalID(c)
	if !ok {
		return
	}
	var in dto.ApprovalDecisionRequest
	vuoto, err := leggiBody(c, &in)
	if err == nil && vuoto {
		err = errors.New("body mancante")
	}
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	d := a.decisore(c)
	r, err := a.servizio.Decidi(id, in.Decision, d, in.Comment)
	if err != nil {
		approvalError(c, err, "decisione dell'approvazione fallita")
		return
	}
	c.JSON(http.StatusOK, a.toApprovalDTO(r, d, a.nomiWorkflow([]model.Approval{*r})))
}

// linkBody legge il body delle richieste dei link firmati.
func linkBody(c *gin.Context) (dto.ApprovalLinkRequest, bool) {
	var in dto.ApprovalLinkRequest
	vuoto, err := leggiBody(c, &in)
	if err == nil && (vuoto || in.Token == "") {
		err = errors.New("token mancante")
	}
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return in, false
	}
	return in, true
}

func toLinkDTO(r *model.Approval, decisione model.ApprovalStatus) dto.ApprovalLinkDTO {
	return dto.ApprovalLinkDTO{
		ID: r.ID, Title: r.Title, Message: r.Message, Summary: r.Summary, Status: string(r.Status),
		Decision: string(decisione), ExpiresAt: r.ExpiresAt, DecidedBy: r.DecidedBy, DecidedAt: r.DecidedAt,
	}
}

// InspectApprovalLink mostra cosa decide un link firmato, senza decidere.
// Non chiede login: la credenziale è il token, letto dal frammento dell'URL
// dalla pagina /approve. 403 per ogni token che non vale.
// @Summary Leggi un link firmato di approvazione
// @Tags approvals
// @Accept json
// @Produce json
// @Param body body dto.ApprovalLinkRequest true "token del link"
// @Success 200 {object} dto.ApprovalLinkDTO
// @Failure 403 {object} map[string]string
// @Router /approval-links/inspect [post]
func (a *ApprovalController) InspectApprovalLink(c *gin.Context) {
	in, ok := linkBody(c)
	if !ok {
		return
	}
	l, err := a.servizio.LeggiLink(in.Token)
	if err != nil {
		approvalError(c, err, "lettura del link di approvazione fallita")
		return
	}
	c.JSON(http.StatusOK, toLinkDTO(l.Approval, l.Decisione))
}

// DecideApprovalLink applica la decisione di un link firmato: vale una
// volta, entro la scadenza della richiesta. 403 per un token che non vale,
// 409 se la richiesta non è più aperta.
// @Summary Decidi con un link firmato
// @Tags approvals
// @Accept json
// @Produce json
// @Param body body dto.ApprovalLinkRequest true "token del link e commento"
// @Success 200 {object} dto.ApprovalLinkDTO
// @Failure 403 {object} map[string]string
// @Failure 409 {object} map[string]string
// @Router /approval-links/decide [post]
func (a *ApprovalController) DecideApprovalLink(c *gin.Context) {
	in, ok := linkBody(c)
	if !ok {
		return
	}
	r, err := a.servizio.DecidiConLink(in.Token, in.Comment)
	if err != nil {
		approvalError(c, err, "decisione con il link di approvazione fallita")
		return
	}
	c.JSON(http.StatusOK, toLinkDTO(r, r.Status))
}
