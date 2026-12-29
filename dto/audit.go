package dto

import "time"

// AuditEventDTO è una riga dell'audit log.
type AuditEventDTO struct {
	ID     uint      `json:"id"`
	At     time.Time `json:"at"`
	Method string    `json:"method"`
	Path   string    `json:"path"`
	Status int       `json:"status"`
	Role   string    `json:"role"`
	// User è l'utente SSO (email o subject); vuoto per token e anonimi.
	User       string `json:"user,omitempty"`
	RemoteAddr string `json:"remote_addr"`
	TargetID   string `json:"target_id,omitempty"`
}

// AuditPage è una pagina dell'audit log.
type AuditPage struct {
	Items []AuditEventDTO `json:"items"`
	Total int64           `json:"total"`
}
