package controller

import (
	"errors"
	"go-va-continous-scanner/middleware"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/services/accesso"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

// datiDiTutti dice se il workflow ha nodi che leggono i dati di tutti i
// team (accesso.NodiDiTutti).
func datiDiTutti(db *gorm.DB, wf uint) (bool, error) {
	var n int64
	err := db.Model(&model.Node{}).Where("workflow_id = ? AND plugin_id IN ?", wf, accesso.NodiDiTutti()).Count(&n).Error
	return n > 0, err
}

// lancioComune decide se chi lavora per team può lanciare il workflow
// comune wf: sì, se non ha nodi che leggono i dati di tutti i team.
func lancioComune(db *gorm.DB, wf uint) error {
	tutti, err := datiDiTutti(db, wf)
	if err != nil {
		return err
	}
	if tutti {
		return vietato("il workflow comune ha nodi che leggono i dati di tutti i team (report, evidenze, grafo, SLA, asset): lo lancia un amministratore")
	}
	return nil
}

// teamDelWorkflow è il team di un workflow; gorm.ErrRecordNotFound se non c'è.
func teamDelWorkflow(db *gorm.DB, id uint) (string, error) {
	var wf model.Workflow
	if err := db.Select("id", "team").First(&wf, id).Error; err != nil {
		return "", nascondi(err, "workflow")
	}
	return wf.Team, nil
}

func runVisibile(db *gorm.DB, acc accesso.Accesso, id uint) error {
	var run model.WorkflowRun
	if err := db.Select("id", "workflow_id").First(&run, id).Error; err != nil {
		return nascondi(err, "run")
	}
	team, err := teamDelWorkflow(db, run.WorkflowID)
	if err != nil {
		return nascondi(err, "run")
	}
	if !acc.Vede(team) {
		return nonTrovato("run")
	}
	// Il run di un workflow comune con un report, un pacchetto di evidenze
	// o un grafo porta nell'output i dati di tutti i team.
	if team == "" && !acc.Tutto {
		if tutti, err := datiDiTutti(db, run.WorkflowID); err != nil || tutti {
			if err != nil {
				return err
			}
			return nonTrovato("run")
		}
	}
	return nil
}

// nascondi trasforma "non c'è" nel 404 della risorsa; gli altri errori
// restano errori del database.
func nascondi(err error, cosa string) error {
	var fuori *fuoriPerimetro
	if errors.Is(err, gorm.ErrRecordNotFound) || errors.As(err, &fuori) {
		return nonTrovato(cosa)
	}
	return err
}

// teamScelto risolve il team chiesto per una risorsa nuova o spostata, e
// risponde lui con 400 o 403 se non va. richiesto nil: per una risorsa nuova
// il team di default dell'accesso (nuova true), per una spostata nessun
// cambio (ritorna nil). Il team deve essere uno che l'accesso gestisce:
// chi lavora per team non crea risorse comuni né di altri team.
func teamScelto(c *gin.Context, richiesto *string, nuova bool) (*string, bool) {
	acc := middleware.AccessoOf(c)
	if richiesto == nil {
		if !nuova {
			return nil, true
		}
		t := acc.TeamDiDefault()
		richiesto = &t
	}
	team := strings.TrimSpace(*richiesto)
	if team != "" {
		if team = accesso.Normalizza(team); team == "" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "team non valido: minuscole, cifre, - e _, al massimo 64 caratteri"})
			return nil, false
		}
	}
	if !acc.Gestisce(team) {
		msg := "scegli uno dei tuoi team: " + strings.Join(acc.Team, ", ")
		if len(acc.Team) == 0 {
			msg = "non fai parte di nessun team: puoi solo leggere e lanciare ciò che è comune"
		}
		c.JSON(http.StatusForbidden, gin.H{"error": msg})
		return nil, false
	}
	return &team, true
}
