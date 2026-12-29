package dto

import (
	"encoding/json"
	"time"

	"go-va-continous-scanner/model"
)

// RunRequest è il body facoltativo di POST /api/workflows/:id/run: i valori
// dei parametri del workflow e, se il run va legato a un ingaggio/perimetro,
// il suo ID.
type RunRequest struct {
	Params map[string]any `json:"params"`
	// IngaggioID lega il run a un ingaggio/perimetro (model.Engagement,
	// docs/DESIGN-AUDIT-PRODOTTO.md §1.6): lo stadio dell'ingaggio di
	// policy.Decidi vi impone perimetro, finestre e soglia d'intrusività. 0
	// (il default, campo assente) = nessun ingaggio, comportamento storico.
	// Il controller lo risolve al lancio (engagementstore.PerLancio):
	// fail-closed se l'ingaggio non è attivo o non è visibile a chi lancia.
	IngaggioID uint `json:"ingaggio_id,omitempty"`
}

// RunSummary è la riga dello storico esecuzioni di un workflow.
type RunSummary struct {
	ID         uint            `json:"id"`
	WorkflowID uint            `json:"workflow_id"`
	Status     model.RunStatus `json:"status"`
	Error      string          `json:"error,omitempty"`
	StartedAt  time.Time       `json:"started_at"`
	// FinishedAt è la fine del run; assente finché è in corso.
	FinishedAt *time.Time `json:"finished_at,omitempty"`
	// ResumedFrom è il run ripreso da questo, se è una ripresa.
	ResumedFrom *uint `json:"resumed_from,omitempty"`
	// Params sono i valori dei parametri con cui è girato il run.
	Params map[string]any `json:"params,omitempty"`
	// TriggerID è il trigger che ha lanciato il run, se l'ha lanciato il
	// cron.
	TriggerID *uint `json:"trigger_id,omitempty"`
	// Summary è il riepilogo del run; assente finché è in corso.
	Summary *RunDigest `json:"summary,omitempty"`
	// OutputPruned: l'output dei nodi non c'è più (pulizia dei run vecchi).
	OutputPruned bool `json:"output_pruned,omitempty"`
}

// RunResponse è l'esito di un'esecuzione di workflow.
type RunResponse struct {
	ID         uint            `json:"id"`
	WorkflowID uint            `json:"workflow_id"`
	Status     model.RunStatus `json:"status"`
	Error      string          `json:"error,omitempty"`
	StartedAt  time.Time       `json:"started_at"`
	// FinishedAt è la fine del run; assente finché è in corso.
	FinishedAt *time.Time `json:"finished_at,omitempty"`
	// ResumedFrom è il run ripreso da questo, se è una ripresa.
	ResumedFrom *uint          `json:"resumed_from,omitempty"`
	Params      map[string]any `json:"params,omitempty"`
	TriggerID   *uint          `json:"trigger_id,omitempty"`
	// IngaggioID lega il run al suo ingaggio/perimetro (0/assente = run non
	// legato, comportamento storico). Si legge dal Lancio salvato del run.
	IngaggioID uint `json:"ingaggio_id,omitempty"`
	// IngaggioVersione è la revisione dell'ingaggio con cui il run è partito:
	// se minore della versione attuale, l'ingaggio è stato modificato dopo il
	// lancio (la console lo segnala).
	IngaggioVersione uint       `json:"ingaggio_versione,omitempty"`
	Summary          *RunDigest `json:"summary,omitempty"`
	// OutputPruned: l'output dei nodi non c'è più (pulizia dei run
	// vecchi); restano esiti, errori e durate.
	OutputPruned bool              `json:"output_pruned,omitempty"`
	NodeRuns     []NodeRunResponse `json:"node_runs"`
}

type NodeRunResponse struct {
	NodeID uint            `json:"node_id"`
	Status model.RunStatus `json:"status"`
	Output json.RawMessage `json:"output,omitempty"`
	Error  string          `json:"error,omitempty"`
	// Iterazione e' il giro del ciclo in cui il nodo e' stato eseguito, quando
	// sta a valle di un nodo che itera.
	Iterazione string `json:"iteration,omitempty"`
	// Reused: esito riusato dal run ripreso, il nodo non è stato rieseguito.
	Reused bool `json:"reused,omitempty"`
	// DurationMs è il tempo impiegato dal plugin; assente se non misurato.
	DurationMs int64 `json:"duration_ms,omitempty"`
	// Policy è la decisione della policy sul nodo; assente per un nodo
	// riusato, saltato o eseguito prima della policy.
	Policy *PolicyDecision `json:"policy,omitempty"`
}

// RunDigest è il riepilogo di un run: quello che tutti i nodi hanno trovato,
// messo insieme. Si salva a fine run e resta anche dopo la pulizia degli
// output.
type RunDigest struct {
	// Findings sono i finding riportati dai nodi nel run (dopo la
	// deduplica), in tutto e per gravità.
	Findings   int            `json:"findings"`
	BySeverity map[string]int `json:"by_severity"`
	// Events è quello che il run ha cambiato nello storico dei finding:
	// new, resolved, changed, reopened.
	Events map[string]int `json:"events"`
	// Nodes sono gli esiti dei nodi (SUCCESS, FAILED, SKIPPED, ...); Reused
	// quanti venivano da un run ripreso.
	Nodes  map[string]int `json:"nodes"`
	Reused int            `json:"reused,omitempty"`
	// Hosts sono gli host dei finding, al più MaxHostRiepilogo, dal più
	// colpito; HostCount quanti sono in tutto.
	Hosts     []string `json:"hosts"`
	HostCount int      `json:"host_count"`
	// AssetsDiscovered sono gli host entrati negli asset con questo run.
	AssetsDiscovered int `json:"assets_discovered"`
	// DurationMs è la durata del run.
	DurationMs int64 `json:"duration_ms,omitempty"`
}

// RunFinding è un finding come l'ha visto un run.
type RunFinding struct {
	Fingerprint string `json:"fingerprint"`
	Severity    string `json:"severity"`
	Title       string `json:"title"`
	Asset       string `json:"asset"`
	Kind        string `json:"kind"`
	NodeID      uint   `json:"node_id,omitempty"`
}

// RunSummaryResponse è GET /api/runs/:runId/summary: il riepilogo e, se
// l'output dei nodi c'è ancora, i finding del run.
type RunSummaryResponse struct {
	RunID        uint         `json:"run_id"`
	WorkflowID   uint         `json:"workflow_id"`
	Summary      RunDigest    `json:"summary"`
	Findings     []RunFinding `json:"findings"`
	Truncated    bool         `json:"truncated,omitempty"`
	OutputPruned bool         `json:"output_pruned,omitempty"`
}
