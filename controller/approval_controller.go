package controller

import (
	"errors"
	"net/http"
	"strconv"

	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/middleware"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/services/approvals"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

// ApprovalController espone le richieste di approvazione di
// approval-gate@builtin: l'elenco e il dettaglio per tutti i ruoli, la
// decisione per chi ha il ruolo minimo della richiesta (e, se il nodo le
// elenca, l'email SSO giusta), e i link firmati, che decidono senza login.
// Guard tiene il viewer in sola lettura; Audit registra ogni decisione,
// anche quelle rifiutate.
type ApprovalController struct {
	servizio *approvals.Servizio
	db       *gorm.DB
	guard    middleware.Config
}

func NewApprovalController(servizio *approvals.Servizio, db *gorm.DB, guard middleware.Config) *ApprovalController {
	return &ApprovalController{servizio: servizio, db: db, guard: guard}
}

// decisore è chi fa la richiesta, come lo vuole il servizio.
func (a *ApprovalController) decisore(c *gin.Context) approvals.Decisore {
	p, ok := middleware.PrincipalOf(c)
	if !ok {
		p = middleware.Identify(a.guard, c.Request)
	}
	d := approvals.Decisore{
		Ruolo: middleware.EffectiveRole(a.guard, p),
		SSO:   p.Auth == middleware.AuthOIDC,
		Email: p.Email,
		// L'email vale per gli approvatori nominativi solo se l'IdP la
		// dice verificata: altrimenti chiunque potrebbe darsi quella altrui.
		EmailVerificata: p.EmailVerified,
		Nome:            p.Actor(),
	}
	switch {
	case d.Nome != "":
	case p.Auth == middleware.AuthToken:
		d.Nome = "token " + p.Role
	default:
		d.Nome = "locale (senza autenticazione)"
	}
	// La stessa identità del lancio (lancioDi): chi ha lanciato il run, o
	// creato il trigger che l'ha lanciato, non decide la richiesta che la
	// policy ha aperto per il suo nodo.
	d.Identita = identitaDi(p)
	return d
}

// approvalError risponde all'errore di un'operazione sulle approvazioni.
func approvalError(c *gin.Context, err error, message string) {
	var de *approvals.DecisioneError
	var re *approvals.RichiestaError
	switch {
	case errors.As(err, &re):
		c.JSON(http.StatusBadRequest, gin.H{"error": re.Error()})
	case errors.As(err, &de) && de.Vietata:
		c.JSON(http.StatusForbidden, gin.H{"error": de.Motivo})
	case errors.As(err, &de):
		c.JSON(http.StatusConflict, gin.H{"error": de.Motivo})
	case errors.Is(err, approvals.ErrNonTrovata):
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
	case errors.Is(err, approvals.ErrTokenNonValido):
		c.JSON(http.StatusForbidden, gin.H{"error": err.Error()})
	default:
		internalError(c, err, message)
	}
}

func queryUint(c *gin.Context, nome string) (uint, bool) {
	v := c.Query(nome)
	if v == "" {
		return 0, true
	}
	n, err := strconv.ParseUint(v, 10, 32)
	if err != nil || n == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": nome + " non valido"})
		return 0, false
	}
	return uint(n), true
}

// ListApprovals elenca le richieste di approvazione, dalla più recente; con
// status=pending, da quella che scade prima.
// @Summary Elenca le richieste di approvazione
// @Tags approvals
// @Produce json
// @Param status query string false "pending, approved, rejected, expired, cancelled"
// @Param workflow_id query int false "workflow"
// @Param run_id query int false "run (anche quello che ha aperto la richiesta)"
// @Param limit query int false "massimo di richieste (default e massimo 500)"
// @Success 200 {object} dto.ApprovalPage
// @Router /approvals [get]
func (a *ApprovalController) ListApprovals(c *gin.Context) {
	f := approvals.Filtro{}
	switch st := model.ApprovalStatus(c.Query("status")); st {
	case "", model.ApprovalPending, model.ApprovalApproved, model.ApprovalRejected, model.ApprovalExpired, model.ApprovalCancelled:
		f.Stato = st
	default:
		c.JSON(http.StatusBadRequest, gin.H{"error": "status non valido: pending, approved, rejected, expired o cancelled"})
		return
	}
	var ok bool
	if f.WorkflowID, ok = queryUint(c, "workflow_id"); !ok {
		return
	}
	if f.RunID, ok = queryUint(c, "run_id"); !ok {
		return
	}
	lim, ok := queryUint(c, "limit")
	if !ok {
		return
	}
	f.Limite = int(lim)
	f.Accesso = accessoFiltro(c)
	rs, err := a.servizio.Store.Lista(f)
	if err != nil {
		internalError(c, err, "lettura delle approvazioni fallita")
		return
	}
	aperte, err := a.servizio.Store.ApertePer(f.Accesso)
	if err != nil {
		internalError(c, err, "conteggio delle approvazioni fallito")
		return
	}
	d := a.decisore(c)
	nomi := a.nomiWorkflow(rs)
	page := dto.ApprovalPage{Items: make([]dto.ApprovalDTO, 0, len(rs)), Pending: aperte}
	for i := range rs {
		page.Items = append(page.Items, a.toApprovalDTO(&rs[i], d, nomi))
	}
	c.JSON(http.StatusOK, page)
}

func approvalID(c *gin.Context) (uint, bool) {
	id, err := strconv.ParseUint(c.Param("id"), 10, 32)
	if err != nil || id == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid ID"})
		return 0, false
	}
	return uint(id), true
}

// GetApproval restituisce una richiesta di approvazione.
// @Summary Dettaglio di una richiesta di approvazione
// @Tags approvals
// @Produce json
// @Param id path int true "ID richiesta"
// @Success 200 {object} dto.ApprovalDTO
// @Router /approvals/{id} [get]
func (a *ApprovalController) GetApproval(c *gin.Context) {
	id, ok := approvalID(c)
	if !ok {
		return
	}
	r, err := a.servizio.Store.Get(id)
	if err != nil {
		approvalError(c, err, "lettura dell'approvazione fallita")
		return
	}
	c.JSON(http.StatusOK, a.toApprovalDTO(r, a.decisore(c), a.nomiWorkflow([]model.Approval{*r})))
}
