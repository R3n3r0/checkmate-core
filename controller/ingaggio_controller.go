package controller

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"

	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/middleware"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/services/engagementstore"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

// IngaggioController espone gli ingaggi/perimetro (model.Engagement,
// docs/DESIGN-AUDIT-PRODOTTO.md §1/§6): la lista e il dettaglio per i team che
// li vedono (accesso.Vede), la creazione in bozza per chi li gestisce
// (accesso.Gestisce, via teamScelto), l'approvazione da parte di un'altra
// persona (no auto-approvazione, §2.4: lo store rifiuta chi li ha creati) e i
// risultati, cioè i run legati all'ingaggio.
//
// Il perimetro per team sta in controller/perimetro.go (caso
// /api/engagements/:id): chi lavora per team non arriva all'ingaggio di un
// altro team nemmeno conoscendone l'ID, e un ingaggio lo gestisce (approva)
// solo chi gestisce il suo team. Chi crea/approva lo identifica Guard
// (attoreDi), come l'audit log; Guard tiene già il viewer in sola lettura.
type IngaggioController struct {
	store *engagementstore.Store
	db    *gorm.DB
	guard middleware.Config
}

func NewIngaggioController(store *engagementstore.Store, db *gorm.DB, guard middleware.Config) *IngaggioController {
	return &IngaggioController{store: store, db: db, guard: guard}
}

// vistaDTO converte una Vista nel dto della console e vi calcola se actor può
// approvare l'ingaggio ora: solo se è in bozza e non l'ha creato lui (stesso
// controllo che lo store riapplica in Approva, ErrAutoApprovazione). Non porta
// mai valori di segreti: la Vista espone solo i nomi NOME@host.
func vistaDTO(v engagementstore.Vista, actor string) dto.EngagementDTO {
	d := dto.EngagementDTO{
		ID: v.ID, Team: v.Team, Nome: v.Nome, Descrizione: v.Descrizione,
		Targets: v.Targets, Finestre: v.Finestre, Livello: v.Livello, Stato: v.Stato,
		RiferimentiSegreti: v.RiferimentiSegreti, Versione: v.Versione,
		CreatoDa: v.CreatoDa, ApprovatoDa: v.ApprovatoDa, ApprovatoIl: v.ApprovatoIl,
		CreatedAt: v.CreatedAt, UpdatedAt: v.UpdatedAt,
	}
	switch {
	case v.Stato != model.EngagementDraft:
		d.Reason = fmt.Sprintf("si approva solo un ingaggio in bozza (è %q)", v.Stato)
	case actor == "" || v.CreatoDa == actor:
		d.Reason = "chi ha creato l'ingaggio non può approvarlo: serve un'altra persona"
	default:
		d.CanApprove = true
	}
	return d
}

// engagementID legge l'ID dell'ingaggio dal percorso.
func engagementID(c *gin.Context) (uint, bool) {
	id, err := strconv.ParseUint(c.Param("id"), 10, 32)
	if err != nil || id == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid ID"})
		return 0, false
	}
	return uint(id), true
}

// erroreIngaggio risponde all'errore di una scrittura sullo store.
func erroreIngaggio(c *gin.Context, err error, cosa string) {
	switch {
	case errors.Is(err, engagementstore.ErrNonValido):
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
	case errors.Is(err, engagementstore.ErrAutoApprovazione):
		c.JSON(http.StatusForbidden, gin.H{"error": err.Error()})
	case errors.Is(err, engagementstore.ErrTransizione):
		c.JSON(http.StatusConflict, gin.H{"error": err.Error()})
	default:
		internalError(c, err, cosa)
	}
}

// ListEngagements elenca gli ingaggi che chi chiede vede, filtrati per team
// dallo store (accesso.Visibili). Vede anche bozze e chiusi: la console li
// gestisce tutti.
// @Summary Elenca gli ingaggi/perimetro
// @Tags engagements
// @Produce json
// @Success 200 {object} dto.EngagementListResponse
// @Router /engagements [get]
func (i *IngaggioController) ListEngagements(c *gin.Context) {
	viste, err := i.store.Lista(middleware.AccessoOf(c))
	if err != nil {
		internalError(c, err, "lettura degli ingaggi fallita")
		return
	}
	actor := attoreDi(c, i.guard)
	out := dto.EngagementListResponse{Items: make([]dto.EngagementDTO, 0, len(viste))}
	for _, v := range viste {
		out.Items = append(out.Items, vistaDTO(v, actor))
	}
	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusOK, out)
}

// GetEngagement restituisce un ingaggio. Il perimetro (perimetro.go) ha già
// controllato che chi chiede veda il suo team.
// @Summary Dettaglio di un ingaggio
// @Tags engagements
// @Produce json
// @Param id path int true "ID ingaggio"
// @Success 200 {object} dto.EngagementDTO
// @Router /engagements/{id} [get]
func (i *IngaggioController) GetEngagement(c *gin.Context) {
	id, ok := engagementID(c)
	if !ok {
		return
	}
	v, trovato, err := i.leggi(id)
	if err != nil {
		internalError(c, err, "lettura dell'ingaggio fallita")
		return
	}
	if !trovato {
		c.JSON(http.StatusNotFound, gin.H{"error": "ingaggio non trovato"})
		return
	}
	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusOK, vistaDTO(v, attoreDi(c, i.guard)))
}

// CreateEngagement crea un ingaggio in bozza: non decide nulla finché
// un'altra persona non lo approva. Il team deve essere uno che chi crea
// gestisce (teamScelto).
// @Summary Crea un ingaggio in bozza
// @Tags engagements
// @Accept json
// @Produce json
// @Param engagement body dto.EngagementRequest true "Ingaggio"
// @Success 201 {object} dto.EngagementDTO
// @Router /engagements [post]
func (i *IngaggioController) CreateEngagement(c *gin.Context) {
	var req dto.EngagementRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	team, ok := teamScelto(c, &req.Team, true)
	if !ok {
		return
	}
	req.Team = *team
	v, err := i.store.Crea(richiestaDa(req), attoreDi(c, i.guard))
	if err != nil {
		erroreIngaggio(c, err, "creazione dell'ingaggio fallita")
		return
	}
	c.JSON(http.StatusCreated, vistaDTO(v, attoreDi(c, i.guard)))
}

// ApproveEngagement porta un ingaggio dalla bozza ad attivo: da qui i run
// legati si decidono dentro il suo perimetro. Chi l'ha creato NON può
// approvarlo (403, §2.4): serve un'altra persona, come per le richieste della
// policy (approvals.puoDecidere). 409 se non è in bozza, 404 se non c'è.
// @Summary Approva un ingaggio (bozza -> attivo)
// @Tags engagements
// @Accept json
// @Produce json
// @Param id path int true "ID ingaggio"
// @Param body body dto.EngagementApproveRequest false "commento"
// @Success 200 {object} dto.EngagementDTO
// @Failure 403 {object} map[string]string
// @Failure 409 {object} map[string]string
// @Router /engagements/{id}/approve [post]
func (i *IngaggioController) ApproveEngagement(c *gin.Context) {
	id, ok := engagementID(c)
	if !ok {
		return
	}
	// Il body (commento) è facoltativo: lo si accetta ma non è obbligatorio.
	var req dto.EngagementApproveRequest
	_, _ = leggiBody(c, &req)
	v, trovato, err := i.store.Approva(id, attoreDi(c, i.guard))
	if err != nil {
		erroreIngaggio(c, err, "approvazione dell'ingaggio fallita")
		return
	}
	if !trovato {
		c.JSON(http.StatusNotFound, gin.H{"error": "ingaggio non trovato"})
		return
	}
	c.JSON(http.StatusOK, vistaDTO(v, attoreDi(c, i.guard)))
}
