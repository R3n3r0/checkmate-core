package filters

import "time"

type PortEnableFilter struct {
	Port      int        `json:"port" filter:"1" searchable:"1"` // i nomi dei campo devono essere uguali ai nomi delle colonne del db il filter identifica il tipo di filtro è può i valori nell'enumFilterType
	HostID    uint       `json:"host_id" filter:"1"`             // i nomi dei campo devono essere uguali ai nomi delle colonne del db il filter identifica il tipo di filtro è può i valori nell'enumFilterType
	ServiceID *uint      `json:"service_id" filter:"1"`
	CreatedAt *time.Time `json:"created_at" filter:"2"` // Filtro per la data di creazione
	UpdatedAt *time.Time `json:"updated_at" filter:"2"` // Filtro per la data di aggiornamento
	SortBy    string     `json:"sort_by" filter:"4"`    // Campo su cui ordinare
	SortOrder string     `json:"sort_order" filter:"5"` // Ordine di ordinamento (asc/desc)
	Page      int        `json:"page"`
	Size      int        `json:"size"`
	Search    string     `json:"search"`
}
