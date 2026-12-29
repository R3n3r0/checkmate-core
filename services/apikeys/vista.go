package apikeys

import (
	"strings"
	"time"

	"go-va-continous-scanner/model"
)

// Richiesta è un token da creare.
type Richiesta struct {
	Name string `json:"name"`
	// Role è operator o viewer.
	Role string `json:"role"`
	// PerTeam limita il token ai Teams e alle risorse comuni; senza, vede
	// tutto come API_TOKEN.
	PerTeam bool     `json:"per_team"`
	Teams   []string `json:"teams"`
	// ExpiresDays è la durata in giorni (1-366, default 90).
	ExpiresDays int `json:"expires_days"`
}

// Vista è un token come lo mostra la lista: senza il token.
type Vista struct {
	ID        uint       `json:"id"`
	Name      string     `json:"name"`
	Prefix    string     `json:"prefix"`
	Role      string     `json:"role"`
	PerTeam   bool       `json:"per_team"`
	Teams     []string   `json:"teams"`
	CreatedBy string     `json:"created_by"`
	CreatedAt time.Time  `json:"created_at"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	LastUsed  *time.Time `json:"last_used,omitempty"`
}

// VistaDi converte la riga.
func VistaDi(k model.APIKey) Vista {
	return Vista{
		ID: k.ID, Name: k.Name, Prefix: k.Prefix, Role: k.Role, PerTeam: k.PerTeam,
		Teams: Teams(k), CreatedBy: k.CreatedBy, CreatedAt: k.CreatedAt,
		ExpiresAt: k.ExpiresAt, LastUsed: k.LastUsed,
	}
}

// Teams sono i team della riga.
func Teams(k model.APIKey) []string {
	if k.Teams == "" {
		return []string{}
	}
	return strings.Split(k.Teams, ",")
}
