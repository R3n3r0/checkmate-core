package model

import (
	"encoding/json"
	"time"

	"gorm.io/gorm"
)

// TriggerType è il tipo di trigger che avvia un workflow. Per ora solo cron;
// in futuro webhook/evento rientrano nello stesso modello.
type TriggerType string

const (
	TriggerCron TriggerType = "cron"
)

// Trigger collega una pianificazione a un workflow: quando scatta, il workflow
// viene eseguito. Il vecchio cron "scan ogni minuto" diventa un caso di questo
// modello generico.
type Trigger struct {
	gorm.Model
	WorkflowID uint        `gorm:"not null;index"`
	Type       TriggerType `gorm:"type:varchar(20);not null"`
	// CronExpr è un'espressione robfig/cron, es. "@every 1m" o "0 */5 * * * *".
	CronExpr string `gorm:"type:varchar(100);not null"`
	Enabled  bool   `gorm:"not null;default:true"`
	// Params sono i valori dei parametri del workflow (oggetto JSON) per i
	// run del trigger; vuoto per un workflow senza parametri.
	Params string
	// AssetParam, se non vuoto, fa del trigger un trigger sugli asset: a
	// ogni scatto un run per ogni asset confermato con il tag AssetTag e la
	// criticità minima AssetCriticality (vuoti = qualunque), con l'host
	// dell'asset nel parametro AssetParam.
	AssetParam       string `gorm:"type:varchar(40);not null;default:''"`
	AssetTag         string `gorm:"type:varchar(100);not null;default:''"`
	AssetCriticality string `gorm:"type:varchar(10);not null;default:''"`
	// CreatedBy è chi ha creato il trigger, nella forma di
	// identita.Codifica: risponde dei run che il trigger lancia e non
	// decide le richieste che la policy apre per i loro nodi
	// (services/approvals). Vuoto per i trigger creati prima del campo, o
	// senza credenziali: il richiedente è allora ignoto. Un trigger non si
	// modifica (si crea e si cancella): se arriverà una modifica, dovrà
	// salvare anche chi l'ha fatta ed escludere entrambi.
	CreatedBy string `gorm:"type:varchar(2000);not null;default:''"`
}

// Valori ritorna i parametri salvati, nil se non ce ne sono o non si
// leggono.
func (t *Trigger) Valori() map[string]any {
	if t.Params == "" {
		return nil
	}
	var v map[string]any
	if json.Unmarshal([]byte(t.Params), &v) != nil {
		return nil
	}
	return v
}

// TriggerAssetRun è l'ultimo run che un trigger sugli asset ha lanciato su
// un host. Lo scatto successivo parte dagli host che aspettano da più
// tempo (mai scansionati per primi): così gli asset oltre MaxAssetsPerFire
// vengono a turno invece di restare sempre fuori.
type TriggerAssetRun struct {
	TriggerID uint      `gorm:"primaryKey;autoIncrement:false"`
	Host      string    `gorm:"primaryKey;type:varchar(255)"`
	StartedAt time.Time `gorm:"not null"`
}

// TriggerLease è il turno di un trigger fra le istanze che condividono il
// database. Ogni istanza ha il suo cron con tutti i trigger; allo scatto
// lancia i run solo l'istanza che aggiorna la riga: nessun'altra la tiene
// (LockedUntil passato) e lo scatto precedente è abbastanza lontano
// (StartedAt), così due istanze con l'orologio un po' diverso non lanciano
// lo stesso scatto due volte. Chi la tiene la rinnova mentre i run girano:
// un'istanza che muore la libera alla scadenza.
type TriggerLease struct {
	TriggerID   uint      `gorm:"primaryKey;autoIncrement:false"`
	Owner       string    `gorm:"type:varchar(100);not null;default:''"`
	StartedAt   time.Time `gorm:"not null"`
	LockedUntil time.Time `gorm:"not null"`
}
