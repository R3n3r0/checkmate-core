package model

import "time"

// Relation è una relazione materializzata: un arco della porta convenzionale
// relations (plugins/findingkit, docs/plugin-dev/03-findings.md) che un nodo
// ha emesso nell'ultimo run in cui è stato eseguito con successo. La scrive
// solo l'host, a fine run (services/relazioni); la legge exposure-graph@builtin
// per ricostruire i percorsi d'attacco anche fra workflow diversi.
//
// Le relazioni di un nodo sono una fotografia: ogni run riuscito del nodo
// sostituisce tutte le sue, un run saltato o fallito le lascia com'erano.
// Cancellare il nodo o il workflow cancella anche le sue relazioni.
type Relation struct {
	ID         uint `gorm:"primaryKey"`
	WorkflowID uint `gorm:"not null;index:idx_relation_nodo,priority:1"`
	NodeID     uint `gorm:"not null;index:idx_relation_nodo,priority:2"`
	// Scope è l'ambito del run che ha scritto la relazione
	// (WorkflowRun.Scope): un nodo ha una fotografia per ogni bersaglio su
	// cui gira. Vuoto per un workflow senza parametri.
	Scope string `gorm:"type:varchar(64);not null;default:''"`
	// Src e Dst sono le impronte dei capi (32 cifre esadecimali), Type il tipo
	// della relazione in kebab-case. Type ha un nome di colonna proprio perché
	// "type" è una parola riservata in più dialetti.
	Src  string `gorm:"type:varchar(32);not null;index"`
	Dst  string `gorm:"type:varchar(32);not null;index"`
	Type string `gorm:"column:relation_type;type:varchar(64);not null"`
	// Etichette e tipi dei capi: al massimo 256 caratteri più l'ellissi.
	SrcLabel string `gorm:"type:varchar(300);not null;default:''"`
	DstLabel string `gorm:"type:varchar(300);not null;default:''"`
	SrcKind  string `gorm:"type:varchar(64);not null;default:''"`
	DstKind  string `gorm:"type:varchar(64);not null;default:''"`
	// Attributes è il JSON degli attributi dell'arco (al massimo 4 KiB),
	// vuoto se non ne ha. Senza tipo esplicito: GORM sceglie text su SQLite e
	// Postgres e longtext su MySQL (vedi NodeRun.Output).
	Attributes string
	// RunID è il run che ha scritto la relazione.
	RunID     uint `gorm:"not null;default:0"`
	CreatedAt time.Time
}

// TableName fissa il nome della tabella.
func (Relation) TableName() string { return "relations" }
