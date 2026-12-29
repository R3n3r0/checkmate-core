package controller

import (
	"go-va-continous-scanner/services/accesso"
	"strings"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

// controllaPerimetro decide per la route della richiesta.
func controllaPerimetro(c *gin.Context, db *gorm.DB, acc accesso.Accesso) error {
	path, metodo := c.FullPath(), c.Request.Method
	switch {
	case path == "/api/runs/compare":
		return perimetroCompare(c, db, acc)
	case strings.HasPrefix(path, "/api/workflows/:id"):
		return perimetroWorkflow(c, db, acc, path, metodo)
	case strings.HasPrefix(path, "/api/runs/:runId"):
		return perimetroRun(c, db, acc, path)
	case path == "/api/triggers/:triggerId":
		return perimetroTrigger(c, db, acc)
	case strings.HasPrefix(path, "/api/findings/:id"):
		return perimetroFinding(c, db, acc, metodo)
	case path == "/api/assets/:id":
		return perimetroAsset(c, db, acc, metodo)
	case strings.HasPrefix(path, "/api/approvals/:id"):
		return perimetroApproval(c, db, acc, metodo)
	case strings.HasPrefix(path, "/api/engagements/:id"):
		return perimetroEngagement(c, db, acc, metodo)
	}
	// Una route con parametri che il perimetro non conosce: fuori. Fanno
	// eccezione quelle che non leggono risorse dei team (i plugin).
	if len(c.Params) > 0 && !strings.HasPrefix(path, "/api/plugins/") {
		return vietato("operazione non disponibile a chi lavora per team")
	}
	return nil
}
