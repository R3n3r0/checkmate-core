package model

import "time"

// Ruoli con cui una richiesta si presenta all'API, dedotti dal token o, per
// chi accede con SSO, dai gruppi dell'identity provider.
const (
	RoleAdmin     = "admin"
	RoleOperator  = "operator"
	RoleViewer    = "viewer"
	RoleAnonymous = "anonymous"
)

// AuditEvent registra una richiesta che modifica qualcosa (POST, PUT, PATCH,
// DELETE su /api), anche quando è stata rifiutata. Non contiene né il token né
// il body: dice chi (per ruolo, utente e indirizzo) ha provato a fare cosa, e
// con quale esito.
type AuditEvent struct {
	ID     uint      `gorm:"primaryKey"`
	At     time.Time `gorm:"not null;index"`
	Method string    `gorm:"type:varchar(10);not null"`
	Path   string    `gorm:"type:varchar(512);not null"`
	Status int       `gorm:"not null"`
	Role   string    `gorm:"type:varchar(20);not null"`
	// Actor è l'utente della sessione SSO (email, o subject se l'identity
	// provider non dà l'email); vuoto per le richieste con token o anonime.
	// La colonna non si chiama "user", parola riservata in Postgres.
	Actor      string `gorm:"type:varchar(320)"`
	RemoteAddr string `gorm:"type:varchar(64)"`
	// TargetID è l'identificativo nel percorso (":id", ":triggerId"...), se
	// la route ne ha uno: un ID numerico o, per i plugin, "<nome>@<runtime>".
	TargetID string `gorm:"type:varchar(200)"`
}
