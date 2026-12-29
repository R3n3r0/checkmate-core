package model

import "time"

// SchemaMigration è una riga del registro delle migrazioni versionate: una per
// migrazione applicata, con la somma di controllo della definizione al momento
// dell'applicazione e il timestamp. La tabella la crea e la riempie
// services/startup/migrations (Esegui). Non entra nel backup portabile — è
// bookkeeping locale dell'istanza, non dato dell'utente — ma il ripristino la
// ricrea vuota e l'avvio successivo ne riconosce lo stato (adozione della
// baseline su un database già allineato).
type SchemaMigration struct {
	// ID è l'identificatore ordinato della migrazione, es. "0001_baseline".
	ID string `gorm:"primaryKey;type:varchar(100)"`
	// Checksum è la somma di controllo della definizione quando è stata
	// applicata: un cambiamento dopo è un avviso, non un errore.
	Checksum string `gorm:"type:varchar(64);not null;default:''"`
	// AppliedAt è quando la migrazione è stata registrata come applicata.
	AppliedAt time.Time `gorm:"not null"`
}

// TableName fissa il nome della tabella, come per asset_meta e plugin_state.
func (SchemaMigration) TableName() string { return "schema_migrations" }
