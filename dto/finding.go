package dto

import (
	"time"

	"go-va-continous-scanner/model"
)

// FindingDTO è un finding come lo vede il client. Evidence e References sono
// già decodificati: nel DB stanno come testo JSON.
type FindingDTO struct {
	ID          uint   `json:"id"`
	Fingerprint string `json:"fingerprint"`
	WorkflowID  uint   `json:"workflow_id"`
	Asset       string `json:"asset"`
	// Host è la macchina dell'asset, ricavata per raggruppare; vuoto se
	// l'asset non è un host. Non fa parte dell'identità del finding.
	Host       string              `json:"host"`
	Kind       string              `json:"kind"`
	Key        string              `json:"key"`
	Severity   string              `json:"severity"`
	Title      string              `json:"title"`
	Detail     string              `json:"detail"`
	Port       int                 `json:"port"`
	Protocol   string              `json:"protocol"`
	Evidence   map[string]any      `json:"evidence"`
	References []string            `json:"references"`
	Status     model.FindingStatus `json:"status"`
	FirstSeen  time.Time           `json:"first_seen"`
	LastSeen   time.Time           `json:"last_seen"`
	ResolvedAt *time.Time          `json:"resolved_at"`
	LastRunID  uint                `json:"last_run_id"`
	// DueAt è la scadenza secondo la politica SLA: first_seen più i giorni
	// della gravità. null se la gravità non ha scadenza. Calcolato, non
	// salvato: cambiare la politica sposta le scadenze di tutti i finding.
	DueAt *time.Time `json:"due_at"`
	// Overdue dice se il finding è aperto e la scadenza è passata.
	Overdue bool `json:"overdue"`
	// Owner, Tags e Criticality sono i metadati dell'host (GET /api/assets)
	// al momento della lettura: vuoti se l'host non ne ha.
	Owner       string   `json:"owner"`
	Tags        []string `json:"tags"`
	Criticality string   `json:"criticality"`
	// Triage è la decisione di una persona, separata da Status: un rischio
	// accettato scaduto risulta già "none" anche prima che l'host lo
	// riscriva (con la sua voce nella storia).
	TriageState     model.TriageState `json:"triage_state"`
	TriageReason    string            `json:"triage_reason"`
	TriageExpiresAt *time.Time        `json:"triage_expires_at"`
	Assignee        string            `json:"assignee"`
	TriageUpdatedAt *time.Time        `json:"triage_updated_at"`
	TriageUpdatedBy string            `json:"triage_updated_by"`
}

// FindingDetailDTO è il finding con la sua storia, dal più recente, e i
// commenti, dal più vecchio.
type FindingDetailDTO struct {
	FindingDTO
	Events   []FindingEventDTO   `json:"events"`
	Comments []FindingCommentDTO `json:"comments"`
}

// TriageRequest è il body di PATCH /api/findings/{id}/triage: i campi
// assenti restano come sono. Reason ed ExpiresAt valgono solo insieme a
// State: motivo obbligatorio per accepted_risk e false_positive, scadenza
// obbligatoria (al massimo fra un anno) solo per accepted_risk. ExpiresAt è
// una data (2027-01-10, valida fino alla fine del giorno UTC) o un istante
// RFC 3339. Assignee vuoto toglie l'assegnatario.
type TriageRequest struct {
	State     *string `json:"state"`
	Reason    *string `json:"reason"`
	ExpiresAt *string `json:"expires_at"`
	Assignee  *string `json:"assignee"`
}

// BulkTriageRequest è il body di POST /api/findings/triage: la stessa
// modifica su più finding (al massimo findings.MaxBulkTriage).
type BulkTriageRequest struct {
	IDs []uint `json:"ids"`
	TriageRequest
}

// BulkTriageError è un finding che la modifica in blocco non ha toccato.
type BulkTriageError struct {
	ID    uint   `json:"id"`
	Error string `json:"error"`
}

// BulkTriageResult è la risposta di POST /api/findings/triage: quanti
// finding sono cambiati, quanti erano già così, e quelli rifiutati (non
// trovati, o risolti per uno stato che vale solo sugli aperti).
type BulkTriageResult struct {
	Updated   int               `json:"updated"`
	Unchanged int               `json:"unchanged"`
	Errors    []BulkTriageError `json:"errors"`
}

// TriageEventDTO è una voce della storia del triage.
type TriageEventDTO struct {
	ID           uint              `json:"id"`
	FindingID    uint              `json:"finding_id"`
	FromState    model.TriageState `json:"from_state"`
	ToState      model.TriageState `json:"to_state"`
	FromAssignee string            `json:"from_assignee"`
	ToAssignee   string            `json:"to_assignee"`
	Reason       string            `json:"reason"`
	ExpiresAt    *time.Time        `json:"expires_at"`
	Actor        string            `json:"actor"`
	Cause        model.TriageCause `json:"cause"`
	RunID        uint              `json:"run_id"`
	CreatedAt    time.Time         `json:"created_at"`
}

// CommentRequest è il body di POST /api/findings/{id}/comments.
type CommentRequest struct {
	Text string `json:"text"`
}

// FindingCommentDTO è un commento su un finding.
type FindingCommentDTO struct {
	ID        uint      `json:"id"`
	FindingID uint      `json:"finding_id"`
	Author    string    `json:"author"`
	Text      string    `json:"text"`
	CreatedAt time.Time `json:"created_at"`
}

// FindingEventDTO è un evento nella storia di un finding.
type FindingEventDTO struct {
	ID         uint                   `json:"id"`
	FindingID  uint                   `json:"finding_id"`
	WorkflowID uint                   `json:"workflow_id"`
	RunID      uint                   `json:"run_id"`
	Type       model.FindingEventType `json:"type"`
	Severity   string                 `json:"severity"`
	Asset      string                 `json:"asset"`
	Title      string                 `json:"title"`
	CreatedAt  time.Time              `json:"created_at"`
}

// FindingPage è una pagina della lista dei finding.
type FindingPage struct {
	Items []FindingDTO `json:"items"`
	Total int64        `json:"total"`
}
