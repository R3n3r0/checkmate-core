package model

import "time"

// AssetMeta sono le informazioni che l'utente aggiunge a un host dei finding
// (findings.HostOf): chi ne risponde, i tag con cui lo classifica, quanto è
// critico per l'organizzazione e qualche nota. I finding non la contengono:
// la si unisce per host quando si leggono, così cambiare proprietario non
// tocca né l'identità né la storia dei finding.
//
// Non è l'Host dell'inventario (IP e alias da scansionare): un host dei
// finding può essere un nome DNS o una rete e non deve esistere in
// inventario.
type AssetMeta struct {
	ID uint `gorm:"primaryKey"`
	// Host è l'host normalizzato come lo calcola findings.HostOf: unico.
	Host string `gorm:"type:varchar(255);not null;uniqueIndex"`
	// Owner è il team o la persona responsabile, testo libero su una riga.
	Owner string `gorm:"type:varchar(200);not null;default:'';index"`
	// Team è il team che vede e gestisce l'asset (services/accesso); vuoto
	// per un asset comune. A differenza di Owner decide l'accesso: i trigger
	// sugli asset di un workflow di un team scelgono solo fra i suoi asset e
	// quelli comuni.
	Team string `gorm:"type:varchar(64);not null;default:'';index"`
	// Tags sono i tag in minuscolo racchiusi da virgole (",dmz,pci,"): così
	// il filtro su un tag è una LIKE '%,tag,%' che vale uguale su SQLite,
	// MySQL e Postgres, senza una tabella in più.
	Tags string `gorm:"type:varchar(1100);not null;default:''"`
	// Criticality è low, medium, high, critical o vuota (non assegnata);
	// CriticalityRank la stessa come numero (0 = non assegnata … 4 =
	// critical), per ordinare e filtrare per criticità minima.
	Criticality     string `gorm:"type:varchar(10);not null;default:''"`
	CriticalityRank int    `gorm:"not null;default:0;index"`
	Notes           string
	// UpdatedBy è chi ha fatto l'ultima modifica, come nell'audit log:
	// l'utente SSO, "token <ruolo>" o l'accesso locale.
	UpdatedBy string `gorm:"type:varchar(320);not null;default:''"`
	// Status dice se l'host fa parte dell'inventario: confirmed (inserito o
	// confermato da una persona, l'unico su cui girano i trigger sugli
	// asset), discovered (trovato da un run, da confermare) o excluded (non
	// è nostro o non va scansionato: i run non lo riportano fra i
	// discovered). Le righe di prima degli stati sono confirmed.
	Status string `gorm:"type:varchar(12);not null;default:'confirmed';index"`
	// Source è chi l'ha trovato la prima volta, per un host scoperto:
	// "workflow <id> · <plugin>". Vuoto per un host inserito a mano.
	Source string `gorm:"type:varchar(200);not null;default:''"`
	// FirstSeen e LastSeen sono il primo e l'ultimo run che l'ha visto (in
	// un finding o su una porta di scoperta); nil se nessun run l'ha mai
	// visto.
	FirstSeen *time.Time
	LastSeen  *time.Time `gorm:"index"`
	CreatedAt time.Time
	UpdatedAt time.Time
}

// TableName fissa il nome della tabella: il plurale di gorm per "meta" non
// è ovvio, e le query a mano (join, sottoquery) lo scrivono per esteso.
func (AssetMeta) TableName() string { return "asset_meta" }

// Stati di un asset.
const (
	AssetConfirmed  = "confirmed"
	AssetDiscovered = "discovered"
	AssetExcluded   = "excluded"
)

// AssetStatuses sono gli stati ammessi.
var AssetStatuses = []string{AssetConfirmed, AssetDiscovered, AssetExcluded}

// Criticità di un host, dalla più bassa.
const (
	CriticalityLow      = "low"
	CriticalityMedium   = "medium"
	CriticalityHigh     = "high"
	CriticalityCritical = "critical"
)

// Criticalities sono le criticità ammesse in ordine crescente.
var Criticalities = []string{CriticalityLow, CriticalityMedium, CriticalityHigh, CriticalityCritical}

// CriticalityRankOf ritorna il rango di una criticità: 1 (low) … 4 (critical),
// 0 se vuota, -1 se non è una criticità.
func CriticalityRankOf(c string) int {
	if c == "" {
		return 0
	}
	for i, v := range Criticalities {
		if v == c {
			return i + 1
		}
	}
	return -1
}
