package model

import "time"

// APIKey è un token API creato da un amministratore dalla console, al posto
// di API_TOKEN quando un'automazione deve avere un ruolo minore o lavorare
// per team (services/accesso). Del token si salva solo lo sha256; Prefix
// sono i primi caratteri, per riconoscerlo nella lista.
type APIKey struct {
	ID        uint   `gorm:"primaryKey"`
	Name      string `gorm:"type:varchar(100);not null"`
	TokenHash string `gorm:"type:varchar(64);not null;uniqueIndex"`
	Prefix    string `gorm:"type:varchar(16);not null"`
	// Role è operator o viewer: le operazioni da amministratore restano ad
	// ADMIN_TOKEN e alle persone.
	Role string `gorm:"type:varchar(20);not null"`
	// Teams sono i team del token separati da virgole; vuoto con PerTeam
	// falso vale tutto, con PerTeam vero solo le risorse comuni.
	PerTeam   bool   `gorm:"not null;default:false"`
	Teams     string `gorm:"type:varchar(3300);not null;default:''"`
	CreatedBy string `gorm:"type:varchar(320);not null;default:''"`
	CreatedAt time.Time
	ExpiresAt *time.Time `gorm:"index"`
	LastUsed  *time.Time
}
