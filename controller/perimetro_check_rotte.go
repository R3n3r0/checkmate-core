package controller

import (
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/services/accesso"
	"net/http"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

// leggiID legge un ID di route come intero positivo scritto con sole cifre.
// Un ID che non è un numero intero positivo scritto con sole cifre si ferma
// qui: i controller lo leggono con strconv.Atoi, che accetta anche "+5", e un
// ID che il perimetro non sa leggere non deve arrivarci.
func leggiID(c *gin.Context, nome string) (uint, bool) {
	v := c.Param(nome)
	if v == "" || strings.Trim(v, "0123456789") != "" {
		return 0, false
	}
	n, err := strconv.ParseUint(v, 10, 64)
	return uint(n), err == nil && n > 0
}

// perimetroCompare decide per /api/runs/compare.
func perimetroCompare(c *gin.Context, db *gorm.DB, acc accesso.Accesso) error {
	for _, q := range []string{"base", "target"} {
		v := c.Query(q)
		n, err := strconv.ParseUint(v, 10, 64)
		if err != nil || n == 0 || strings.Trim(v, "0123456789") != "" {
			return nonTrovato("run")
		}
		if err := runVisibile(db, acc, uint(n)); err != nil {
			return err
		}
	}
	return nil
}

// perimetroWorkflow decide per /api/workflows/:id.
func perimetroWorkflow(c *gin.Context, db *gorm.DB, acc accesso.Accesso, path, metodo string) error {
	wf, ok := leggiID(c, "id")
	if !ok {
		return nonTrovato("workflow")
	}
	team, err := teamDelWorkflow(db, wf)
	if err != nil {
		return err
	}
	if !acc.Vede(team) {
		return nonTrovato("workflow")
	}
	// Un workflow comune si legge e si lancia, ma lo gestisce (modifica,
	// trigger, stato, ripristino, giri sugli asset) solo chi vede tutto.
	lancio := metodo == http.MethodPost && path == "/api/workflows/:id/run"
	if !lettura(metodo) && !lancio && !acc.Gestisce(team) {
		return vietato("il workflow è comune: lo modifica solo un amministratore")
	}
	if lancio && !acc.Gestisce(team) {
		return lancioComune(db, wf)
	}
	return nil
}

// perimetroRun decide per /api/runs/:runId.
func perimetroRun(c *gin.Context, db *gorm.DB, acc accesso.Accesso, path string) error {
	run, ok := leggiID(c, "runId")
	if !ok {
		return nonTrovato("run")
	}
	if err := runVisibile(db, acc, run); err != nil {
		return err
	}
	// Riprendere un run è lanciarne un altro.
	if path == "/api/runs/:runId/resume" {
		var r model.WorkflowRun
		if err := db.Select("id", "workflow_id").First(&r, run).Error; err != nil {
			return nascondi(err, "run")
		}
		if team, err := teamDelWorkflow(db, r.WorkflowID); err != nil || !acc.Gestisce(team) {
			if err != nil {
				return nascondi(err, "run")
			}
			return lancioComune(db, r.WorkflowID)
		}
	}
	return nil
}

// perimetroTrigger decide per /api/triggers/:triggerId.
func perimetroTrigger(c *gin.Context, db *gorm.DB, acc accesso.Accesso) error {
	t, ok := leggiID(c, "triggerId")
	if !ok {
		return nonTrovato("trigger")
	}
	var trig model.Trigger
	if err := db.Select("id", "workflow_id").First(&trig, t).Error; err != nil {
		return nascondi(err, "trigger")
	}
	team, err := teamDelWorkflow(db, trig.WorkflowID)
	if err != nil {
		return nascondi(err, "trigger")
	}
	if !acc.Vede(team) {
		return nonTrovato("trigger")
	}
	if !acc.Gestisce(team) {
		return vietato("il trigger è di un workflow comune: lo modifica solo un amministratore")
	}
	return nil
}
