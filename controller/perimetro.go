package controller

// Perimetro dei team sulle route con un ID.
//
// Chi lavora per team (services/accesso) non deve arrivare a un workflow,
// run, trigger, finding, asset o approvazione di un altro team nemmeno
// conoscendone l'ID. Invece di ripetere il controllo in ogni handler,
// PerimetroTeam lo fa una volta sola, prima di tutti, guardando il percorso
// della route (c.FullPath) e i suoi parametri: una risorsa fuori dal
// perimetro risponde 404, come una che non c'è. Le liste le filtrano gli
// handler (Filter.Accesso e simili).
//
// Fail-closed: una route con parametri che il perimetro non conosce è
// rifiutata a chi lavora per team, così una route nuova non apre un buco
// finché qualcuno non dice come si controlla.

import (
	"errors"
	"net/http"
	"strings"

	"go-va-continous-scanner/middleware"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

// lettura sono i metodi che non modificano.
func lettura(m string) bool {
	return m == http.MethodGet || m == http.MethodHead || m == http.MethodOptions
}

// PerimetroTeam ritorna il middleware del perimetro. Va registrato dopo
// Guard, che associa il Principal alla richiesta.
func PerimetroTeam(db *gorm.DB) gin.HandlerFunc {
	return func(c *gin.Context) {
		acc := middleware.AccessoOf(c)
		if acc.Tutto || !strings.HasPrefix(c.Request.URL.Path, "/api/") {
			c.Next()
			return
		}
		if err := controllaPerimetro(c, db, acc); err != nil {
			var fuori *fuoriPerimetro
			if errors.As(err, &fuori) {
				c.AbortWithStatusJSON(fuori.status, gin.H{"error": fuori.msg})
				return
			}
			internalError(c, err, "perimetro dei team")
			c.Abort()
			return
		}
		c.Next()
	}
}

type fuoriPerimetro struct {
	status int
	msg    string
}

func (e *fuoriPerimetro) Error() string { return e.msg }

func nonTrovato(cosa string) error {
	return &fuoriPerimetro{http.StatusNotFound, cosa + " non trovato"}
}

func vietato(msg string) error { return &fuoriPerimetro{http.StatusForbidden, msg} }
