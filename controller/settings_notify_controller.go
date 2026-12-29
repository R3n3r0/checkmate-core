package controller

import (
	"errors"
	"fmt"
	"go-va-continous-scanner/logger"
	"go-va-continous-scanner/services/notifier"
	"go-va-continous-scanner/services/settings"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
)

// GetApprovalsNotify ritorna la configurazione della notifica lato server
// delle richieste di approvazione della policy. Non contiene segreti (solo i
// nomi delle variabili d'ambiente).
//
// @Summary Notifica delle approvazioni della policy
// @Tags settings
// @Produce json
// @Success 200 {object} settings.NotificaImpostata
// @Router /settings/approvals-notify [get]
func (s *SettingsController) GetApprovalsNotify(c *gin.Context) {
	n, err := s.store.Notifica()
	if err != nil {
		internalError(c, err, "lettura della notifica delle approvazioni")
		return
	}
	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusOK, n)
}

// PutApprovalsNotify salva la configurazione della notifica. Solo admin.
//
// @Summary Salva la notifica delle approvazioni della policy
// @Tags settings
// @Accept json
// @Produce json
// @Param body body notifier.Config true "configurazione della notifica"
// @Success 200 {object} settings.NotificaImpostata
// @Failure 400 {object} map[string]string
// @Router /settings/approvals-notify [put]
func (s *SettingsController) PutApprovalsNotify(c *gin.Context) {
	var in notifier.Config
	vuoto, err := leggiBody(c, &in)
	if err == nil && vuoto {
		err = errors.New("body mancante")
	}
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	attore := s.attore(c)
	n, err := s.store.AggiornaNotifica(in, attore)
	if errors.Is(err, settings.ErrValidazione) {
		c.JSON(http.StatusBadRequest, gin.H{"error": strings.TrimPrefix(err.Error(), settings.ErrValidazione.Error()+": ")})
		return
	}
	if err != nil {
		internalError(c, err, "salvataggio della notifica delle approvazioni")
		return
	}
	logger.LogInfo(fmt.Sprintf("notifica delle approvazioni aggiornata da %s: attiva=%t, canale %q, su apertura=%t, promemoria=%t",
		attore, n.Config.Enabled, n.Config.Channel, n.Config.OnOpen, n.Config.Reminder))
	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusOK, n)
}

// DeleteApprovalsNotify ripristina i default (notifica spenta). Solo admin.
//
// @Summary Ripristina la notifica delle approvazioni predefinita
// @Tags settings
// @Produce json
// @Success 200 {object} settings.NotificaImpostata
// @Router /settings/approvals-notify [delete]
func (s *SettingsController) DeleteApprovalsNotify(c *gin.Context) {
	n, err := s.store.RipristinaNotifica()
	if err != nil {
		internalError(c, err, "ripristino della notifica delle approvazioni")
		return
	}
	logger.LogInfo(fmt.Sprintf("notifica delle approvazioni ripristinata ai default da %s", s.attore(c)))
	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusOK, n)
}

// TestApprovalsNotify invia un messaggio di prova al canale configurato. Senza
// body prova la configurazione salvata; con un body prova quei valori. Solo
// admin.
//
// @Summary Prova la notifica delle approvazioni
// @Tags settings
// @Accept json
// @Produce json
// @Param body body notifier.Config false "configurazione da provare (facoltativa)"
// @Success 200 {object} notifier.EsitoProva
// @Failure 400 {object} map[string]string
// @Router /settings/approvals-notify/test [post]
func (s *SettingsController) TestApprovalsNotify(c *gin.Context) {
	var in notifier.Config
	vuoto, err := leggiBody(c, &in)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	var cfg notifier.Config
	if vuoto {
		n, err := s.store.Notifica()
		if err != nil {
			internalError(c, err, "lettura della notifica delle approvazioni")
			return
		}
		cfg, err = s.store.CandidataNotifica(n.Config)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": strings.TrimPrefix(err.Error(), settings.ErrValidazione.Error()+": ")})
			return
		}
	} else {
		cfg, err = s.store.CandidataNotifica(in)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": strings.TrimPrefix(err.Error(), settings.ErrValidazione.Error()+": ")})
			return
		}
	}
	esito := s.provaNotifica(c, cfg)
	if !esito.OK {
		logger.LogInfo(fmt.Sprintf("prova della notifica delle approvazioni (canale %s, %s) fallita: %s",
			esito.Channel, esito.Destination, esito.Error))
	}
	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusOK, esito)
}
