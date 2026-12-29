package controller

import (
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/services/accesso"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

// perimetroFinding decide per /api/findings/:id.
func perimetroFinding(c *gin.Context, db *gorm.DB, acc accesso.Accesso, metodo string) error {
	f, ok := leggiID(c, "id")
	if !ok {
		return nonTrovato("finding")
	}
	var row model.Finding
	if err := db.Select("id", "workflow_id").First(&row, f).Error; err != nil {
		return nascondi(err, "finding")
	}
	team, err := teamDelWorkflow(db, row.WorkflowID)
	if err != nil {
		return nascondi(err, "finding")
	}
	if !acc.Vede(team) {
		return nonTrovato("finding")
	}
	// Il triage e i commenti di un finding si leggono con chi vede il
	// workflow, ma li modifica (triage, commenti) solo chi lo gestisce:
	// un finding comune lo tratta solo un amministratore, come l'asset,
	// il trigger e l'approvazione.
	if !lettura(metodo) && !acc.Gestisce(team) {
		return vietato("il finding è di un workflow comune: lo gestisce solo un amministratore")
	}
	return nil
}

// perimetroAsset decide per /api/assets/:id.
func perimetroAsset(c *gin.Context, db *gorm.DB, acc accesso.Accesso, metodo string) error {
	a, ok := leggiID(c, "id")
	if !ok {
		return nonTrovato("asset")
	}
	var row model.AssetMeta
	if err := db.Select("id", "team").First(&row, a).Error; err != nil {
		return nascondi(err, "asset")
	}
	if !acc.Vede(row.Team) {
		return nonTrovato("asset")
	}
	if !lettura(metodo) && !acc.Gestisce(row.Team) {
		return vietato("l'asset è comune: lo modifica solo un amministratore")
	}
	return nil
}

// perimetroApproval decide per /api/approvals/:id.
func perimetroApproval(c *gin.Context, db *gorm.DB, acc accesso.Accesso, metodo string) error {
	a, ok := leggiID(c, "id")
	if !ok {
		return nonTrovato("approvazione")
	}
	var row model.Approval
	if err := db.Select("id", "workflow_id").First(&row, a).Error; err != nil {
		return nascondi(err, "approvazione")
	}
	team, err := teamDelWorkflow(db, row.WorkflowID)
	if err != nil {
		return nascondi(err, "approvazione")
	}
	if !acc.Vede(team) {
		return nonTrovato("approvazione")
	}
	if team == "" {
		tutti, err := datiDiTutti(db, row.WorkflowID)
		if err != nil {
			return err
		}
		if tutti {
			return nonTrovato("approvazione")
		}
	}
	// Decidere l'approvazione di un workflow comune è gestirlo.
	if !lettura(metodo) && !acc.Gestisce(team) {
		return vietato("l'approvazione è di un workflow comune: la decide un amministratore")
	}
	return nil
}

// perimetroEngagement decide per /api/engagements/:id.
func perimetroEngagement(c *gin.Context, db *gorm.DB, acc accesso.Accesso, metodo string) error {
	eng, ok := leggiID(c, "id")
	if !ok {
		return nonTrovato("ingaggio")
	}
	var row model.Engagement
	if err := db.Select("id", "team").First(&row, eng).Error; err != nil {
		return nascondi(err, "ingaggio")
	}
	// Un ingaggio ha sempre un team vero (lo store lo normalizza e lo
	// pretende non vuoto): niente ingaggi comuni.
	if !acc.Vede(row.Team) {
		return nonTrovato("ingaggio")
	}
	// L'approvazione dell'ingaggio (bozza -> attivo) e ogni altra scrittura
	// le fa solo chi gestisce il team; la lista e i risultati si leggono con
	// chi lo vede.
	if !lettura(metodo) && !acc.Gestisce(row.Team) {
		return vietato("l'ingaggio è di un altro team: lo gestisce chi fa parte di quel team")
	}
	return nil
}
