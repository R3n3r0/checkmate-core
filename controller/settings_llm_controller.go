package controller

import (
	"errors"
	"fmt"
	"go-va-continous-scanner/logger"
	"go-va-continous-scanner/plugins/netguard"
	"go-va-continous-scanner/services/settings"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
)

// LLMSettingsResponse è la risposta di GET e PUT /api/settings/llm.
type LLMSettingsResponse struct {
	settings.LLM
	// Effective è la configurazione che l'agente userà: dalla console
	// ("ui"), dall'ambiente ("env") o nessuna ("none").
	Effective      settings.InUso `json:"effective"`
	DefaultModel   string         `json:"default_model"`
	DefaultBaseURL string         `json:"default_base_url"`
	// SecretKeySource dice da dove arriva la chiave di cifratura: "env"
	// (CHECKMATE_SECRET_KEY) o "file" (secret.key).
	SecretKeySource string `json:"secret_key_source"`
}

func (s *SettingsController) risposta(c *gin.Context, l settings.LLM) {
	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusOK, LLMSettingsResponse{
		LLM:             l,
		Effective:       s.store.InUso(),
		DefaultModel:    settings.DefaultModello,
		DefaultBaseURL:  settings.DefaultBaseURL,
		SecretKeySource: s.store.Cifratore().FonteChiave(),
	})
}

// GetLLM ritorna l'impostazione del modello LLM, senza la chiave API: solo
// se c'è e le ultime quattro cifre.
//
// @Summary Impostazioni del modello LLM dell'agente
// @Tags settings
// @Produce json
// @Success 200 {object} LLMSettingsResponse
// @Router /settings/llm [get]
func (s *SettingsController) GetLLM(c *gin.Context) {
	l, err := s.store.LLM()
	if err != nil {
		internalError(c, err, "lettura delle impostazioni LLM")
		return
	}
	s.risposta(c, l)
}

// PutLLM salva l'impostazione. api_key omessa lascia la chiave salvata, ""
// la cancella. Solo admin.
//
// @Summary Salva le impostazioni del modello LLM dell'agente
// @Tags settings
// @Accept json
// @Produce json
// @Param body body settings.AggiornaLLM true "base_url, model, allow_http, api_key (facoltativa)"
// @Success 200 {object} LLMSettingsResponse
// @Failure 400 {object} map[string]string
// @Router /settings/llm [put]
func (s *SettingsController) PutLLM(c *gin.Context) {
	var in settings.AggiornaLLM
	vuoto, err := leggiBody(c, &in)
	if err == nil && vuoto {
		err = errors.New("body mancante")
	}
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	attore := s.attore(c)
	l, err := s.store.AggiornaLLM(in, attore)
	if errors.Is(err, settings.ErrValidazione) {
		c.JSON(http.StatusBadRequest, gin.H{"error": strings.TrimPrefix(err.Error(), settings.ErrValidazione.Error()+": ")})
		return
	}
	if err != nil {
		internalError(c, err, "salvataggio delle impostazioni LLM")
		return
	}
	chiave := "invariata"
	switch {
	case in.APIKey != nil && *in.APIKey == "":
		chiave = "cancellata"
	case in.APIKey != nil:
		chiave = "sostituita"
	}
	logger.LogInfo(fmt.Sprintf("impostazioni LLM aggiornate da %s: endpoint %s, modello %q, chiave API %s",
		attore, netguard.Oscura(l.BaseURL), l.Model, chiave))
	s.risposta(c, l)
}

// TestLLM prova la connessione all'endpoint: GET /models con la chiave.
// Senza body prova la configurazione in uso; con un body prova quei valori
// prima di salvarli (api_key omessa = quella salvata). Solo admin.
//
// @Summary Prova la connessione al modello LLM
// @Tags settings
// @Accept json
// @Produce json
// @Param body body settings.AggiornaLLM false "valori da provare (facoltativi)"
// @Success 200 {object} settings.EsitoProva
// @Failure 400 {object} map[string]string
// @Router /settings/llm/test [post]
func (s *SettingsController) TestLLM(c *gin.Context) {
	var in settings.AggiornaLLM
	vuoto, err := leggiBody(c, &in)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	var r settings.Risolta
	if vuoto {
		r, err = s.store.Risolvi(c.Request.Context())
	} else {
		r, err = s.store.Candidata(in)
	}
	if err != nil {
		msg := err.Error()
		if errors.Is(err, settings.ErrValidazione) {
			msg = strings.TrimPrefix(msg, settings.ErrValidazione.Error()+": ")
		}
		c.JSON(http.StatusBadRequest, gin.H{"error": msg})
		return
	}
	esito := s.prova(c, r)
	if !esito.OK {
		logger.LogInfo(fmt.Sprintf("prova della connessione LLM verso %s fallita: %s", esito.Endpoint, esito.Error))
	}
	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusOK, esito)
}
