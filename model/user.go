package model

import "time"

// User è una persona che è entrata almeno una volta con SSO (OIDC). Si
// aggiorna a ogni login: serve all'audit log e alla console, non decide
// l'accesso, che dipende dai gruppi presenti nel token al momento del login.
type User struct {
	ID uint `gorm:"primaryKey"`
	// Issuer e Subject identificano l'utente presso l'identity provider: il
	// subject è univoco solo dentro il suo issuer.
	Issuer    string    `gorm:"type:varchar(255);not null;uniqueIndex:idx_user_identity"`
	Subject   string    `gorm:"type:varchar(255);not null;uniqueIndex:idx_user_identity"`
	Email     string    `gorm:"type:varchar(320)"`
	Name      string    `gorm:"type:varchar(255)"`
	Role      string    `gorm:"type:varchar(20);not null"`
	LastLogin time.Time `gorm:"not null"`
	CreatedAt time.Time
}

// Session è una sessione della console aperta con SSO. Il cookie porta un id
// casuale; qui se ne salva solo lo sha256, così chi legge il database non può
// impersonare gli utenti. Ruolo e dati dell'utente sono quelli del login.
type Session struct {
	ID        uint   `gorm:"primaryKey"`
	TokenHash string `gorm:"type:varchar(64);not null;uniqueIndex"`
	UserID    uint   `gorm:"not null;index"`
	Subject   string `gorm:"type:varchar(255);not null"`
	Email     string `gorm:"type:varchar(320)"`
	Name      string `gorm:"type:varchar(255)"`
	Role      string `gorm:"type:varchar(20);not null"`
	// EmailVerified è email_verified dell'IdP al login (e ai ricontrolli):
	// gli approvatori nominativi di approval-gate la richiedono.
	EmailVerified bool `gorm:"not null;default:false"`
	// Teams sono i team del login (OIDC_TEAM_GROUP_PREFIX), separati da
	// virgole; vuoto senza team.
	Teams     string    `gorm:"type:varchar(3300);not null;default:''"`
	CreatedAt time.Time `gorm:"not null"`
	// ExpiresAt è la scadenza assoluta (SESSION_MAX dal login); LastSeen
	// serve alla scadenza per inattività (SESSION_IDLE).
	ExpiresAt time.Time `gorm:"not null;index"`
	LastSeen  time.Time `gorm:"not null;index"`
	// RefreshToken e IDToken sono quelli dati dall'IdP al login, cifrati con
	// la chiave dei segreti (services/settings): il primo serve a
	// ricontrollare ruolo e team durante la sessione (OIDC_REVALIDATE), il
	// secondo al logout presso l'IdP. Vuoti se l'IdP non li dà.
	RefreshToken string
	IDToken      string
	// RevalidatedAt è l'ultimo ricontrollo con l'IdP (nil: solo il login).
	// RevalSeq cresce a ogni ricontrollo: chi lo prenota con un UPDATE
	// condizionato è il solo a farlo, anche con più istanze.
	RevalidatedAt *time.Time
	RevalSeq      int `gorm:"not null;default:0"`
}
