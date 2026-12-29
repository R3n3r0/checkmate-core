package dto

import (
	"time"

	"go-va-continous-scanner/model"
)

// RunRef identifica un run in un confronto.
type RunRef struct {
	ID         uint            `json:"id"`
	WorkflowID uint            `json:"workflow_id"`
	Status     model.RunStatus `json:"status"`
	StartedAt  time.Time       `json:"started_at"`
	Params     map[string]any  `json:"params,omitempty"`
	Summary    *RunDigest      `json:"summary,omitempty"`
}

// FindingChange è un finding presente in entrambi i run con gravità o
// titolo diversi.
type FindingChange struct {
	Before RunFinding `json:"before"`
	After  RunFinding `json:"after"`
}

// NodeComparison è un nodo nei due run.
type NodeComparison struct {
	NodeID         uint            `json:"node_id"`
	Name           string          `json:"name"`
	PluginID       string          `json:"plugin_id,omitempty"`
	BaseStatus     model.RunStatus `json:"base_status,omitempty"`
	TargetStatus   model.RunStatus `json:"target_status,omitempty"`
	BaseDuration   int64           `json:"base_duration_ms,omitempty"`
	TargetDuration int64           `json:"target_duration_ms,omitempty"`
	BaseFindings   int             `json:"base_findings"`
	TargetFindings int             `json:"target_findings"`
}

// RunComparison è GET /api/runs/compare: cosa cambia dal run base al run
// target. Added sono i finding che target ha e base no, Removed il
// contrario, Changed quelli con gravità o titolo diversi.
type RunComparison struct {
	Base      RunRef           `json:"base"`
	Target    RunRef           `json:"target"`
	Added     []RunFinding     `json:"added"`
	Removed   []RunFinding     `json:"removed"`
	Changed   []FindingChange  `json:"changed"`
	Unchanged int              `json:"unchanged"`
	Truncated bool             `json:"truncated,omitempty"`
	Nodes     []NodeComparison `json:"nodes"`
}
