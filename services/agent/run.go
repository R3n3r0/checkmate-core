package agent

import (
	"sync"

	"go-va-continous-scanner/plugincontract"
)

// Tetti sulle dimensioni.
const (
	// maxUscitaModello è quanto dell'uscita di uno strumento arriva al
	// modello: oltre si tronca, in modo deterministico.
	maxUscitaModello = 16 << 10
	// maxUscitaTraccia è quanto dell'uscita resta nella traccia di ogni passo.
	maxUscitaTraccia = 2 << 10
	// maxErrore è la lunghezza massima di un messaggio d'errore riportato.
	maxErrore = 1000
	// maxReport è la lunghezza massima del report.
	maxReport = 32 << 10
)

// Esiti di un passo.
const (
	EsitoOK        = "ok"
	EsitoErrore    = "errore"
	EsitoRifiutato = "rifiutato"
	EsitoLimite    = "limite"
)

// Motivi di arresto dell'agente.
const (
	FineCompletato    = "completato"
	FineMaxSteps      = "max_steps"
	FineTimeout       = "timeout"
	FineErroreModello = "errore_modello"
)

// Passo è una chiamata a uno strumento, come resta nella traccia.
type Passo struct {
	N          int            `json:"n"`
	Tool       string         `json:"tool"`
	ToolName   string         `json:"tool_name"`
	Args       map[string]any `json:"args,omitempty"`
	DurationMs int64          `json:"duration_ms"`
	Status     string         `json:"status"`
	Error      string         `json:"error,omitempty"`
	Output     string         `json:"output,omitempty"`
	Findings   int            `json:"findings,omitempty"`
	// Looked dice se lo strumento ha emesso l'uscita findings (anche vuota):
	// è ciò che conta per la copertura.
	Looked  bool     `json:"looked,omitempty"`
	Targets []string `json:"targets,omitempty"`
	// Policy è la decisione della policy sulla chiamata, anche quando
	// consente. Manca nei passi rifiutati prima di arrivarci (argomenti non
	// in JSON, limite di chiamate, perimetro targets). Una chiamata negata
	// ha Status rifiutato e qui l'esito della policy.
	Policy *DecisionePolicy `json:"policy,omitempty"`
}

// Copertura dice quali coppie strumento × destinazione l'agente ha guardato.
type Copertura struct {
	Complete bool     `json:"complete"`
	Missing  []string `json:"missing,omitempty"`
}

// Traccia è l'uscita result del nodo.
type Traccia struct {
	Objective string `json:"objective"`
	Provider  string `json:"provider"`
	// Endpoint è schema e host dell'endpoint LLM (senza percorso).
	Endpoint    string    `json:"endpoint,omitempty"`
	Model       string    `json:"model"`
	Targets     []string  `json:"targets"`
	Tools       []string  `json:"tools"`
	Steps       []Passo   `json:"steps"`
	ModelCalls  int       `json:"model_calls"`
	ToolCalls   int       `json:"tool_calls"`
	Rejected    int       `json:"rejected"`
	Errors      int       `json:"errors"`
	Stopped     string    `json:"stopped"`
	DurationMs  int64     `json:"duration_ms"`
	Findings    int       `json:"findings"`
	FindingPort string    `json:"findings_port"`
	Coverage    Copertura `json:"coverage"`
	Warnings    []string  `json:"warnings,omitempty"`
}

// stato è lo stato condiviso di un'esecuzione: contatori, traccia, uscite
// degli strumenti, copertura.
type stato struct {
	mu        sync.Mutex
	cfg       *configValida
	nonce     string
	passi     []Passo
	chiamate  int
	modello   int
	fine      string
	usciteOK  []plugincontract.Output
	copertura map[string]map[string]bool // pluginID -> voce -> guardata
}
