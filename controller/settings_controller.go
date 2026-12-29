package controller

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"go-va-continous-scanner/middleware"
	"go-va-continous-scanner/services/notifier"
	"go-va-continous-scanner/services/settings"

	"github.com/gin-gonic/gin"
)

// SettingsController espone le impostazioni del server modificabili dalla
// console: il modello LLM dell'agente e la politica SLA dei finding. Le modifiche e la prova sono
// riservate all'amministratore (middleware.SettingsAdmin); la lettura è per
// tutti i ruoli e non contiene mai la chiave API.
type SettingsController struct {
	store *settings.Store
	guard middleware.Config
	// prova è settings.Prova; i test possono sostituirla.
	prova func(*gin.Context, settings.Risolta) settings.EsitoProva
	// provaNotifica invia la notifica di prova delle approvazioni; i test
	// possono sostituirla.
	provaNotifica func(*gin.Context, notifier.Config) notifier.EsitoProva
}

func NewSettingsController(store *settings.Store, guard middleware.Config, notificatore *notifier.Notifier) *SettingsController {
	return &SettingsController{store: store, guard: guard, prova: func(c *gin.Context, r settings.Risolta) settings.EsitoProva {
		return settings.Prova(c.Request.Context(), r)
	}, provaNotifica: func(c *gin.Context, cfg notifier.Config) notifier.EsitoProva {
		if notificatore == nil {
			return notifier.EsitoProva{Channel: cfg.Channel, Error: "notifica non disponibile in questo server"}
		}
		return notificatore.Prova(c.Request.Context(), cfg)
	}}
}

// leggiBody decodifica il body JSON rifiutando i campi sconosciuti. vuoto
// dice se il body mancava.
func leggiBody(c *gin.Context, dst any) (vuoto bool, err error) {
	b, err := io.ReadAll(c.Request.Body)
	if err != nil {
		return false, errors.New("body illeggibile")
	}
	if len(bytes.TrimSpace(b)) == 0 {
		return true, nil
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		// Il messaggio di encoding/json non riporta i valori (la chiave).
		return false, fmt.Errorf("body non valido: %s", strings.TrimPrefix(err.Error(), "json: "))
	}
	return false, nil
}

// attore è chi fa la richiesta, per updated_by e per il log.
func (s *SettingsController) attore(c *gin.Context) string {
	p, ok := middleware.PrincipalOf(c)
	if !ok {
		p = middleware.Identify(s.guard, c.Request)
	}
	if a := p.Actor(); a != "" {
		return a
	}
	switch p.Auth {
	case middleware.AuthToken:
		return "token " + p.Role
	}
	return "locale (senza autenticazione)"
}
