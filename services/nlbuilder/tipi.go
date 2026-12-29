package nlbuilder

import (
	"context"

	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/pluginhost"
	"go-va-continous-scanner/services/settings"
)

// Catalogo è ciò che il costruttore usa del registry: l'elenco dei plugin
// installati con il loro manifest, nodi integrati compresi.
type Catalogo interface {
	List() []pluginhost.Entry
}

// Validatore verifica il grafo come al salvataggio; flow.Service lo
// soddisfa con ValidaBozza.
type Validatore interface {
	ValidaBozza(req *dto.WorkflowCreateRequest) error
}

// SorgenteLLM ritorna endpoint, chiave e modello: settings.Store.Risolvi.
type SorgenteLLM func(ctx context.Context) (settings.Risolta, error)

// New crea il costruttore.
func New(cat Catalogo, val Validatore, cron func(string) error, llm SorgenteLLM) *Builder {
	return &Builder{Catalogo: cat, Validatore: val, Cron: cron, LLM: llm, posti: make(chan struct{}, MaxInCorso)}
}

// Richiesta è il body di POST /api/workflows/draft.
type Richiesta struct {
	Prompt string `json:"prompt"`
}

// Bozza è la proposta: name, nodes ed edges hanno la forma di
// WorkflowCreateRequest, pronta per il salvataggio se Valid.
type Bozza struct {
	Name  string              `json:"name"`
	Nodes []dto.NodeCreateDTO `json:"nodes"`
	Edges []dto.EdgeCreateDTO `json:"edges"`
	// Cron è l'espressione del trigger proposto, vuota se la richiesta non
	// chiede una pianificazione. Il trigger si crea dopo il salvataggio.
	Cron string `json:"cron"`
	// Notes è la spiegazione del modello: testo non fidato, da mostrare
	// come testo semplice.
	Notes string `json:"notes"`
	// Valid dice se la bozza ha superato tutti i controlli; Errors sono
	// quelli rimasti dopo le riparazioni.
	Valid    bool     `json:"valid"`
	Errors   []string `json:"errors,omitempty"`
	Warnings []string `json:"warnings,omitempty"`
	// Rounds sono le proposte del modello: 1 più le riparazioni.
	Rounds   int    `json:"rounds"`
	Model    string `json:"model"`
	Endpoint string `json:"endpoint"`
	// Format è il formato di risposta usato: json_schema, json_object o
	// testo.
	Format string `json:"format"`
}
