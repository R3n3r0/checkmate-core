package model

import "time"

// PluginState è lo stato persistente di un nodo (plugincontract.Manifest.State):
// il JSON che il plugin ha restituito in Output.State l'ultima volta che il
// nodo è riuscito, e che riceve in Input.State all'esecuzione successiva. Lo
// scrive solo l'host, uno per nodo di un workflow: un plugin non vede lo
// stato degli altri nodi, nemmeno di un altro nodo con lo stesso plugin.
//
// Un nodo che cambia plugin diventa un nodo nuovo (nuovo ID, vedi
// flow.syncGraph) e riparte senza stato; cancellare il nodo o il workflow
// cancella anche il suo stato.
type PluginState struct {
	ID         uint `gorm:"primaryKey"`
	WorkflowID uint `gorm:"not null;uniqueIndex:idx_plugin_state_ambito,priority:1"`
	NodeID     uint `gorm:"not null;uniqueIndex:idx_plugin_state_ambito,priority:2"`
	// Scope è l'ambito del run che ha scritto lo stato (WorkflowRun.Scope):
	// un nodo ha uno stato per ogni bersaglio su cui gira, così i
	// certificati già visti di un dominio non nascondono quelli di un
	// altro. Vuoto per un workflow senza parametri.
	Scope string `gorm:"type:varchar(64);not null;default:'';uniqueIndex:idx_plugin_state_ambito,priority:3"`
	// PluginID è il plugin che ha scritto lo stato ("<nome>@<runtime>"): uno
	// stato di un altro plugin non viene mai passato.
	PluginID string `gorm:"type:varchar(200);not null"`
	// State è il JSON così come il plugin l'ha restituito. Senza tipo
	// esplicito: GORM sceglie text su SQLite e Postgres e longtext su MySQL
	// (vedi NodeRun.Output).
	State string
	// Size è la dimensione di State in byte, per l'elenco della console.
	Size int `gorm:"not null;default:0"`
	// RunID è il run che ha scritto lo stato per ultimo.
	RunID     uint `gorm:"not null;default:0"`
	CreatedAt time.Time
	UpdatedAt time.Time
}

// IndiceVecchioPluginState è l'indice unico (workflow, nodo) di prima degli
// ambiti: la migrazione lo toglie, altrimenti un secondo ambito dello
// stesso nodo non si potrebbe salvare.
const IndiceVecchioPluginState = "idx_plugin_state_nodo"

// TableName fissa il nome della tabella, come per asset_meta.
func (PluginState) TableName() string { return "plugin_state" }
