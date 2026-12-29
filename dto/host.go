package dto

import "time"

// HostRequestDTO rappresenta i dati necessari per creare o aggiornare un host
type HostRequestDTO struct {
	IP    string `json:"ip" binding:"required"`    // Indirizzo IP
	Alias string `json:"alias" binding:"required"` // Alias dell'host
}

// HostRequestUpdateDTO rappresenta i dati necessari per creare o aggiornare un host
type HostRequestUpdateDTO struct {
	Alias string `json:"alias" binding:"required"` // Alias dell'host
}

// HostResponseDTO rappresenta i dati restituiti per un host
type HostResponseDTO struct {
	ID        uint      `json:"id"`         // ID dell'host
	IP        string    `json:"ip"`         // Indirizzo IP
	Alias     string    `json:"alias"`      // Alias dell'host
	CreatedAt time.Time `json:"created_at"` // Data di creazione
	UpdatedAt time.Time `json:"updated_at"` // Data di aggiornamento
}

type HostFilterRequest struct {
	IP        string     `form:"ip"`         // Filtro per l'indirizzo IP
	Alias     string     `form:"alias"`      // Filtro per l'alias del server
	CreatedAt *time.Time `form:"created_at"` // Filtro per la data di creazione
	UpdatedAt *time.Time `form:"updated_at"` // Filtro per la data di aggiornamento
	SortBy    string     `form:"sort_by"`    // Campo su cui ordinare
	SortOrder string     `form:"sort_order"` // Ordine di ordinamento (asc/desc)
	Page      int        `form:"page"`
	Size      int        `form:"size"`
	Search    string     `form:"search"`
}
