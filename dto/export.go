package dto

import "time"

// FormatoWorkflow è il formato di un workflow esportato.
const FormatoWorkflow = "checkmate.workflow/v1"

// WorkflowExport è un workflow fuori dal database: il playbook da tenere in
// git, spostare fra istanze o importare (POST /api/workflows/import). I nodi
// si riferiscono con Key, senza ID; niente trigger, run, stato o finding.
type WorkflowExport struct {
	Format string          `json:"format"`
	Name   string          `json:"name"`
	Params []WorkflowParam `json:"params,omitempty"`
	Nodes  []NodeCreateDTO `json:"nodes"`
	Edges  []EdgeCreateDTO `json:"edges"`
}

// WorkflowRevisionSummary è una riga dello storico delle versioni di un
// workflow (GET /api/workflows/:id/revisions).
type WorkflowRevisionSummary struct {
	Version   int       `json:"version"`
	CreatedAt time.Time `json:"created_at"`
	// Actor è chi ha salvato la versione, come nell'audit log.
	Actor     string `json:"actor,omitempty"`
	Name      string `json:"name"`
	NodeCount int    `json:"node_count"`
}

// WorkflowRevisionResponse è una versione con il workflow com'era.
type WorkflowRevisionResponse struct {
	WorkflowRevisionSummary
	Workflow WorkflowExport `json:"workflow"`
}
