package controller

import (
	"encoding/json"
	"fmt"
	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/services/engagementstore"
	"net/http"

	"github.com/gin-gonic/gin"
)

// maxRunRisultati limita i run restituiti nei risultati di un ingaggio.
const maxRunRisultati = 200

// EngagementResults restituisce l'ingaggio, l'anteprima di ciò che impone a un
// run e i run che vi sono legati (dal più recente). Il perimetro (perimetro.go)
// ha già controllato l'accesso al team.
// @Summary Risultati di un ingaggio (run legati)
// @Tags engagements
// @Produce json
// @Param id path int true "ID ingaggio"
// @Success 200 {object} dto.EngagementResults
// @Router /engagements/{id}/results [get]
func (i *IngaggioController) EngagementResults(c *gin.Context) {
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
	runs, err := i.runLegati(id, v.Versione)
	if err != nil {
		internalError(c, err, "lettura dei run dell'ingaggio fallita")
		return
	}
	actor := attoreDi(c, i.guard)
	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusOK, dto.EngagementResults{
		Engagement: vistaDTO(v, actor),
		Preview:    anteprima(v),
		Runs:       runs,
	})
}

// leggi legge un ingaggio dal DB; trovato false se non c'è.
func (i *IngaggioController) leggi(id uint) (engagementstore.Vista, bool, error) {
	var righe []model.Engagement
	if err := i.db.Where("id = ?", id).Limit(1).Find(&righe).Error; err != nil {
		return engagementstore.Vista{}, false, err
	}
	if len(righe) == 0 {
		return engagementstore.Vista{}, false, nil
	}
	return engagementstore.VistaDi(righe[0]), true, nil
}

// anteprima proietta nell'anteprima della console ciò che l'ingaggio impone a
// un run: perimetro, finestre e soglia d'intrusività, più gli avvisi utili per
// non lasciare un ingaggio muto per sbaglio (§2.7).
func anteprima(v engagementstore.Vista) dto.EngagementPreview {
	p := dto.EngagementPreview{
		Stato: v.Stato, Targets: v.Targets, Finestre: v.Finestre, Livello: v.Livello,
	}
	if v.Stato != model.EngagementAttivo {
		p.Avvisi = append(p.Avvisi, fmt.Sprintf("l'ingaggio è %q: nessun run offensivo legato parte finché non è attivo", v.Stato))
	}
	if len(v.Finestre) == 0 {
		p.Avvisi = append(p.Avvisi, "nessuna finestra temporale: l'ingaggio vale a ogni ora")
	}
	return p
}

// lancioRun è la parte del WorkflowRun.Lancio che lega un run a un ingaggio
// (services/flow/policy.go lancioSalvato). Si legge solo l'ID e la versione:
// non servono le altre parti del lancio.
type lancioRun struct {
	IngaggioID       uint `json:"ingaggio_id"`
	IngaggioVersione uint `json:"ingaggio_versione"`
}

// runLegati sono i run legati all'ingaggio id, dal più recente. Il legame vive
// nel JSON WorkflowRun.Lancio (non c'è una colonna indicizzata): si pre-filtra
// con una LIKE sull'ID e si conferma leggendo il JSON, così "1" non prende
// "10". versioneAttuale serve solo a marcare i run partiti con una versione
// ormai superata dell'ingaggio.
func (i *IngaggioController) runLegati(id, versioneAttuale uint) ([]dto.EngagementRunDTO, error) {
	var righe []model.WorkflowRun
	pattern := fmt.Sprintf(`%%"ingaggio_id":%d%%`, id)
	if err := i.db.Where("lancio LIKE ?", pattern).Order("id desc").Limit(maxRunRisultati).Find(&righe).Error; err != nil {
		return nil, err
	}
	out := make([]dto.EngagementRunDTO, 0, len(righe))
	for idx := range righe {
		r := righe[idx]
		var l lancioRun
		if json.Unmarshal([]byte(r.Lancio), &l) != nil || l.IngaggioID != id {
			continue
		}
		d := dto.EngagementRunDTO{
			ID: r.ID, WorkflowID: r.WorkflowID, Status: r.Status, Error: r.Error,
			StartedAt: r.CreatedAt, IngaggioVersione: l.IngaggioVersione,
		}
		if r.Status != model.RunRunning && r.Status != model.RunWaiting && r.Status != model.RunPending {
			t := r.UpdatedAt
			d.FinishedAt = &t
		}
		out = append(out, d)
	}
	return out, nil
}

// richiestaDa converte il dto di creazione nella richiesta dello store.
func richiestaDa(req dto.EngagementRequest) engagementstore.Richiesta {
	return engagementstore.Richiesta{
		Team: req.Team, Nome: req.Nome, Descrizione: req.Descrizione,
		Targets: req.Targets, Finestre: req.Finestre, Livello: req.Livello,
		RiferimentiSegreti: req.RiferimentiSegreti,
	}
}
