package controller

import (
	"go-va-continous-scanner/dto"
	"net/http"

	"github.com/gin-gonic/gin"
)

// TriageFinding cambia stato di triage e assegnatario di un finding.
// @Summary Triage di un finding
// @Tags findings
// @Accept json
// @Produce json
// @Param id path int true "ID finding"
// @Param body body dto.TriageRequest true "state, reason, expires_at, assignee (i campi assenti restano)"
// @Success 200 {object} dto.FindingDetailDTO
// @Failure 400 {object} map[string]string
// @Failure 404 {object} map[string]string
// @Failure 409 {object} map[string]string
// @Router /findings/{id}/triage [patch]
func (f *FindingController) TriageFinding(c *gin.Context) {
	id, ok := findingID(c)
	if !ok {
		return
	}
	var in dto.TriageRequest
	if !bodyOrBadRequest(c, &in) {
		return
	}
	resp, err := f.store.Triage(id, in, f.attore(c))
	if err != nil {
		triageError(c, err, "triage del finding fallito")
		return
	}
	c.JSON(http.StatusOK, resp)
}

// BulkTriage applica la stessa modifica di triage a più finding.
// @Summary Triage di più finding
// @Tags findings
// @Accept json
// @Produce json
// @Param body body dto.BulkTriageRequest true "ids (al massimo 500) e la modifica"
// @Success 200 {object} dto.BulkTriageResult
// @Failure 400 {object} map[string]string
// @Router /findings/triage [post]
func (f *FindingController) BulkTriage(c *gin.Context) {
	var in dto.BulkTriageRequest
	if !bodyOrBadRequest(c, &in) {
		return
	}
	resp, err := f.store.TriageBulkPer(in, f.attore(c), accessoFiltro(c))
	if err != nil {
		triageError(c, err, "triage in blocco fallito")
		return
	}
	c.JSON(http.StatusOK, resp)
}

// AddComment aggiunge un commento a un finding.
// @Summary Commenta un finding
// @Tags findings
// @Accept json
// @Produce json
// @Param id path int true "ID finding"
// @Param body body dto.CommentRequest true "text (al massimo 4000 caratteri)"
// @Success 201 {object} dto.FindingCommentDTO
// @Failure 400 {object} map[string]string
// @Failure 404 {object} map[string]string
// @Router /findings/{id}/comments [post]
func (f *FindingController) AddComment(c *gin.Context) {
	id, ok := findingID(c)
	if !ok {
		return
	}
	var in dto.CommentRequest
	if !bodyOrBadRequest(c, &in) {
		return
	}
	resp, err := f.store.AddComment(id, in.Text, f.attore(c))
	if err != nil {
		triageError(c, err, "commento del finding fallito")
		return
	}
	c.JSON(http.StatusCreated, resp)
}

// TriageHistory restituisce la storia del triage di un finding.
// @Summary Storia del triage di un finding
// @Tags findings
// @Produce json
// @Param id path int true "ID finding"
// @Success 200 {array} dto.TriageEventDTO
// @Failure 404 {object} map[string]string
// @Router /findings/{id}/history [get]
func (f *FindingController) TriageHistory(c *gin.Context) {
	id, ok := findingID(c)
	if !ok {
		return
	}
	resp, err := f.store.TriageHistory(id)
	if err != nil {
		triageError(c, err, "lettura della storia del triage fallita")
		return
	}
	c.JSON(http.StatusOK, resp)
}
