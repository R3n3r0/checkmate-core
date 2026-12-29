package agent

import (
	"context"
	"fmt"
	"time"

	"github.com/cloudwego/eino-ext/components/model/openai"
	"github.com/cloudwego/eino/components/model"
	"go-va-continous-scanner/plugins/netguard"
	"go-va-continous-scanner/services/settings"
)

// L'agente parla solo con API OpenAI o compatibili (OpenAI, Azure OpenAI con
// l'API v1, OpenRouter, vLLM, Ollama, LM Studio...), con il componente
// openai di eino-ext.
const (
	// ProviderOpenAI è il solo provider: lo riporta la traccia, e una config
	// salvata con provider "openai" (o vuoto) resta valida.
	ProviderOpenAI = "openai"
	// maxTokenRisposta limita ogni risposta del modello.
	maxTokenRisposta = 4096
	// timeoutRichiesta limita ogni richiesta HTTP all'endpoint; il timeout
	// del nodo resta comunque il tetto.
	timeoutRichiesta = 3 * time.Minute
)

// SorgenteLLM ritorna endpoint, chiave e modello di default da usare. In
// produzione è settings.Store.Risolvi: impostazioni della console, poi
// OPENAI_BASE_URL e OPENAI_API_KEY dell'ambiente dell'host. Endpoint e
// chiave li sceglie solo l'amministratore: la config del nodo non ha
// base_url, così chi modifica un workflow non può dirottare la chiave verso
// un proprio server. Il nodo può scegliere solo il modello.
type SorgenteLLM func(ctx context.Context) (settings.Risolta, error)

// modelloOpenAI è la FabbricaModello di produzione.
func (e *Executor) modelloOpenAI(ctx context.Context, nome string) (model.ToolCallingChatModel, string, string, error) {
	src := e.LLM
	if src == nil {
		src = settings.DaAmbiente
	}
	cfg, err := src(ctx)
	if err != nil {
		return nil, "", "", fmt.Errorf("agente: %w", err)
	}
	if nome == "" {
		nome = cfg.Model
	}
	if nome == "" {
		nome = settings.DefaultModello
	}
	zero := float32(0)
	maxTok := maxTokenRisposta
	cm, err := openai.NewChatModel(ctx, &openai.ChatModelConfig{
		APIKey: cfg.APIKey, BaseURL: cfg.BaseURL, Model: nome,
		// Il client passa da netguard e non segue i redirect (vedi
		// settings.ClientHTTP).
		HTTPClient:  settings.ClientHTTP(cfg.BaseURL, timeoutRichiesta),
		Temperature: &zero, MaxTokens: &maxTok,
	})
	if err != nil {
		return nil, "", "", fmt.Errorf("agente: modello openai: %w", err)
	}
	return cm, netguard.Oscura(cfg.BaseURL), nome, nil
}
