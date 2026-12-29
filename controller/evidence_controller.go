package controller

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"go-va-continous-scanner/logger"
	"go-va-continous-scanner/services/evidencepack"
)

// EvidenceController espone la chiave pubblica che verifica i pacchetti di
// evidence-pack@builtin. La chiave privata non esce mai dall'host.
type EvidenceController struct {
	firma *evidencepack.Firmatario
}

func NewEvidenceController(f *evidencepack.Firmatario) *EvidenceController {
	return &EvidenceController{firma: f}
}

// PublicKey ritorna la chiave pubblica ed25519 dei pacchetti di evidenze.
// @Summary Chiave pubblica dei pacchetti di evidenze
// @Tags evidence
// @Produce json
// @Success 200 {object} evidencepack.ChiavePubblica
// @Router /evidence-pack/public-key [get]
func (e *EvidenceController) PublicKey(c *gin.Context) {
	k, err := e.firma.Pubblica()
	if err != nil {
		logger.LogErrorWithLine(err, "chiave pubblica dei pacchetti di evidenze")
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "chiave di firma dei pacchetti non disponibile"})
		return
	}
	c.JSON(http.StatusOK, k)
}
