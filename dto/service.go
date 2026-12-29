package dto

import "time"

// ServiceRequestDTO rappresenta i dati necessari per creare o aggiornare un Service
type ServiceRequestDTO struct {
	Name  string `json:"name" binding:"required"`  // Alias del Service
	Regex string `json:"regex" binding:"required"` // Alias del  Service
}

// ServiceRequestUpdateDTO rappresenta i dati necessari per creare o aggiornare un Service
type ServiceRequestUpdateDTO struct {
	Name  string `json:"name" binding:"required"`  // Alias del Service
	Regex string `json:"regex" binding:"required"` // Alias del Service
}

// ServiceResponseDTO rappresenta i dati restituiti per un Service
type ServiceResponseDTO struct {
	ID        uint      `json:"id"`         // ID del Service
	Name      string    `json:"name"`       // Indirizzo IP
	Regex     string    `json:"regex"`      // Alias del Service
	CreatedAt time.Time `json:"created_at"` // Data di creazione
	UpdatedAt time.Time `json:"updated_at"` // Data di aggiornamento
}

type ServiceFilterRequest struct {
	Name      string     `form:"name"`       // Filtro per l'indirizzo IP
	CreatedAt *time.Time `form:"created_at"` // Filtro per la data di creazione
	UpdatedAt *time.Time `form:"updated_at"` // Filtro per la data di aggiornamento
	SortBy    string     `form:"sort_by"`    // Campo su cui ordinare
	SortOrder string     `form:"sort_order"` // Ordine di ordinamento (asc/desc)
	Page      int        `form:"page"`
	Size      int        `form:"size"`
	Search    string     `form:"search"`
}
