package dto

import "time"

// PortEnableRequestDTO rappresenta i dati necessari per creare o aggiornare un PortEnable
type PortEnableRequestDTO struct {
	Port      int   `json:"port" binding:"required"`    // Alias del PortEnable
	HostId    uint  `json:"host_id" binding:"required"` // Alias del  PortEnable
	ServiceId *uint `json:"service_id" `
}

// PortEnableRequestUpdateDTO rappresenta i dati necessari per creare o aggiornare un PortEnable
type PortEnableRequestUpdateDTO struct {
	Port      int   `json:"port"`    // Alias del PortEnable
	HostId    uint  `json:"host_id"` // Alias del  PortEnable
	ServiceId *uint `json:"service_id" `
}

// PortEnableResponseDTO rappresenta i dati restituiti per un PortEnable TODO:// forse devo aggiungere l'intero oggetto service da restituire
type PortEnableResponseDTO struct {
	ID        uint      `json:"id"`         // ID del PortEnable
	Port      int       `json:"port"`       // Indirizzo IP
	HostId    uint      `json:"host_id"`    // Alias del PortEnable
	ServiceId *uint     `json:"service_id"` // Alias del PortEnable
	CreatedAt time.Time `json:"created_at"` // Data di creazione
	UpdatedAt time.Time `json:"updated_at"` // Data di aggiornamento
}

type PortEnableFilterRequest struct {
	Port      int        `form:"port"`    // i nomi dei campo devono essere uguali ai nomi delle colonne del db il filter identifica il tipo di filtro è può i valori nell'enumFilterType
	HostID    uint       `form:"host_id"` // i nomi dei campo devono essere uguali ai nomi delle colonne del db il filter identifica il tipo di filtro è può i valori nell'enumFilterType
	ServiceID *uint      `form:"service_id"`
	CreatedAt *time.Time `form:"created_at"` // Filtro per la data di creazione
	UpdatedAt *time.Time `form:"updated_at"` // Filtro per la data di aggiornamento
	SortBy    string     `form:"sort_by"`    // Campo su cui ordinare
	SortOrder string     `form:"sort_order"` // Ordine di ordinamento (asc/desc)
	Page      int        `form:"page"`
	Size      int        `form:"size"`
	Search    string     `form:"search"`
}
