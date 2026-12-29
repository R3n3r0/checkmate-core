package nlbuilder

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"go-va-continous-scanner/services/settings"
)

// Il costruttore parla con l'endpoint OpenAI o compatibile delle
// impostazioni (lo stesso dell'agente), con POST /chat/completions.
const (
	// maxTokenRisposta limita la risposta del modello: un grafo di 25 nodi
	// con le config sta largo in 6000 token.
	maxTokenRisposta = 6000
	// timeoutRichiesta limita ogni richiesta HTTP all'endpoint.
	timeoutRichiesta = 2 * time.Minute
	// maxCorpoRisposta è il tetto del body letto dall'endpoint.
	maxCorpoRisposta = 1 << 20
)

// modoRisposta è il formato chiesto al modello. Si parte dallo structured
// output (json_schema, con l'enum degli ID installati); un endpoint che non
// lo conosce risponde 400 e si ripiega su JSON mode, poi sul solo prompt.
type modoRisposta int

const (
	modoSchema modoRisposta = iota
	modoJSON
	modoLibero
)

func (m modoRisposta) String() string {
	switch m {
	case modoSchema:
		return "json_schema"
	case modoJSON:
		return "json_object"
	}
	return "testo"
}

type messaggio struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

// errFormato è il rifiuto del formato di risposta: si prova il successivo.
var errFormato = errors.New("formato di risposta non supportato dall'endpoint")

// chiamata fa una richiesta di chat completion e ritorna il contenuto del
// primo messaggio. Gli errori non contengono né la chiave né la URL
// completa dell'endpoint.
func (b *Builder) chiamata(ctx context.Context, cfg settings.Risolta, modello string, msgs []messaggio, modo modoRisposta, schema json.RawMessage) (string, error) {
	corpo := map[string]any{
		"model":       modello,
		"messages":    msgs,
		"temperature": 0,
		"max_tokens":  maxTokenRisposta,
	}
	switch modo {
	case modoSchema:
		corpo["response_format"] = map[string]any{
			"type":        "json_schema",
			"json_schema": map[string]any{"name": "bozza_workflow", "strict": true, "schema": schema},
		}
	case modoJSON:
		corpo["response_format"] = map[string]string{"type": "json_object"}
	}
	raw, err := json.Marshal(corpo)
	if err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, cfg.BaseURL+"/chat/completions", bytes.NewReader(raw))
	if err != nil {
		return "", fmt.Errorf("richiesta all'endpoint LLM non valida")
	}
	req.Header.Set("Content-Type", "application/json")
	if cfg.APIKey != "" {
		req.Header.Set("Authorization", "Bearer "+cfg.APIKey)
	}
	client := b.client
	if client == nil {
		client = settings.ClientHTTP(cfg.BaseURL, timeoutRichiesta)
	}
	resp, err := client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		// L'errore di net/http riporta la URL: resta fuori dal messaggio.
		return "", fmt.Errorf("endpoint LLM non raggiungibile (%s)", causaRete(err))
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxCorpoRisposta+1))
	if err != nil {
		return "", fmt.Errorf("lettura della risposta dell'endpoint LLM fallita")
	}
	if len(body) > maxCorpoRisposta {
		return "", fmt.Errorf("risposta dell'endpoint LLM oltre %d KiB", maxCorpoRisposta>>10)
	}
	if resp.StatusCode != http.StatusOK {
		msg := settings.Ripulisci(settings.MessaggioErrore(body), cfg.APIKey)
		// 400 e 422 con un formato strutturato: l'endpoint (o il modello)
		// non conosce response_format, si prova il successivo.
		if modo != modoLibero && (resp.StatusCode == http.StatusBadRequest || resp.StatusCode == http.StatusUnprocessableEntity) {
			return "", fmt.Errorf("%w: %s", errFormato, msg)
		}
		if msg == "" {
			return "", fmt.Errorf("l'endpoint LLM ha risposto HTTP %d", resp.StatusCode)
		}
		return "", fmt.Errorf("l'endpoint LLM ha risposto HTTP %d: %s", resp.StatusCode, msg)
	}
	var out struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
				Refusal string `json:"refusal"`
			} `json:"message"`
			FinishReason string `json:"finish_reason"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(body, &out); err != nil || len(out.Choices) == 0 {
		return "", fmt.Errorf("risposta dell'endpoint LLM senza messaggi")
	}
	c := out.Choices[0]
	if c.Message.Refusal != "" {
		return "", fmt.Errorf("il modello ha rifiutato la richiesta: %s", settings.Ripulisci(c.Message.Refusal, cfg.APIKey))
	}
	if c.FinishReason == "length" {
		return "", fmt.Errorf("risposta del modello troncata (limite di %d token): semplifica la richiesta", maxTokenRisposta)
	}
	if strings.TrimSpace(c.Message.Content) == "" {
		return "", fmt.Errorf("risposta del modello vuota")
	}
	return c.Message.Content, nil
}

// causaRete riduce un errore di rete a una parola, senza URL né indirizzi.
func causaRete(err error) string {
	s := err.Error()
	switch {
	case strings.Contains(s, "timeout"), strings.Contains(s, "deadline"):
		return "timeout"
	case strings.Contains(s, "redirect"):
		return "redirect non seguito: correggi il base URL"
	case strings.Contains(s, "refused"):
		return "connessione rifiutata"
	case strings.Contains(s, "no such host"):
		return "nome non risolto"
	case strings.Contains(s, "bloccat"):
		return "destinazione bloccata da netguard"
	case strings.Contains(s, "certificate"), strings.Contains(s, "x509"):
		return "certificato TLS non valido"
	}
	return "errore di rete"
}
