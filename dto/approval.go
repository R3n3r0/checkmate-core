package dto

import "time"

// ApprovalDTO è una richiesta di approvazione di approval-gate@builtin come
// la vede la console. Non porta mai il nonce dei link firmati né i link.
type ApprovalDTO struct {
	ID           uint      `json:"id"`
	WorkflowID   uint      `json:"workflow_id"`
	WorkflowName string    `json:"workflow_name,omitempty"`
	RunID        uint      `json:"run_id"`
	OriginRunID  uint      `json:"origin_run_id"`
	NodeID       uint      `json:"node_id"`
	Status       string    `json:"status"`
	Title        string    `json:"title"`
	Message      string    `json:"message,omitempty"`
	Summary      string    `json:"summary,omitempty"`
	ApproverRole string    `json:"approver_role"`
	Approvers    []string  `json:"approvers,omitempty"`
	SignedLinks  bool      `json:"signed_links"`
	OnTimeout    string    `json:"on_timeout"`
	ExpiresAt    time.Time `json:"expires_at"`
	// DecidedBy, DecidedVia, Comment e DecidedAt sono l'audit della
	// decisione: chi, da dove (console, link, timeout, system), con quale
	// commento e quando.
	DecidedBy  string     `json:"decided_by,omitempty"`
	DecidedVia string     `json:"decided_via,omitempty"`
	Comment    string     `json:"comment,omitempty"`
	DecidedAt  *time.Time `json:"decided_at,omitempty"`
	CreatedAt  time.Time  `json:"created_at"`
	// CanDecide dice se chi chiede può decidere ora la richiesta; se no,
	// Reason spiega perché (ruolo, elenco delle persone, già decisa).
	CanDecide bool   `json:"can_decide"`
	Reason    string `json:"reason,omitempty"`
	// Kind è "policy" per una richiesta aperta da una regola con esito
	// "approvazione" prima che il nodo parta, assente per approval-gate.
	Kind string `json:"kind,omitempty"`
	// Iteration è il giro del ciclo del nodo, per le richieste della policy.
	Iteration string `json:"iteration,omitempty"`
	// Rule è la regola di policy che ha chiesto l'approvazione ("db:N").
	Rule string `json:"rule,omitempty"`
	// RequestedBy è chi ha lanciato il run (e i run che riprende), o creato
	// il trigger o il token API che l'ha lanciato, in identita.Codifica ("persona:sub=<subject>;email=<email>",
	// "apikey:id=<ID>;nome=<nome>", "token"): non può decidere la
	// richiesta. "ignoto" per un trigger creato prima che si salvasse chi
	// lo crea: la decide chiunque abbia il ruolo.
	RequestedBy string `json:"requested_by,omitempty"`
}

// ApprovalPage è l'elenco delle richieste, con quante sono ancora aperte.
type ApprovalPage struct {
	Items   []ApprovalDTO `json:"items"`
	Pending int64         `json:"pending"`
}

// ApprovalDecisionRequest è il body di POST /api/approvals/:id/decision.
type ApprovalDecisionRequest struct {
	// Decision: approve o reject.
	Decision string `json:"decision"`
	Comment  string `json:"comment"`
}

// ApprovalLinkRequest è il body delle richieste dei link firmati: il token
// che la pagina /approve legge dal frammento dell'URL e, per decide, il
// commento facoltativo.
type ApprovalLinkRequest struct {
	Token   string `json:"token"`
	Comment string `json:"comment"`
}

// ApprovalLinkDTO è ciò che un link firmato mostra prima di decidere: la
// richiesta (senza l'elenco delle persone) e la decisione che il link prende.
type ApprovalLinkDTO struct {
	ID        uint       `json:"id"`
	Title     string     `json:"title"`
	Message   string     `json:"message,omitempty"`
	Summary   string     `json:"summary,omitempty"`
	Status    string     `json:"status"`
	Decision  string     `json:"decision"`
	ExpiresAt time.Time  `json:"expires_at"`
	DecidedBy string     `json:"decided_by,omitempty"`
	DecidedAt *time.Time `json:"decided_at,omitempty"`
}
