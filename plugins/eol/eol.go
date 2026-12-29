// Package eol e' la libreria comune dei plugin che devono dire se un
// prodotto e' fuori supporto (web-fingerprint, smb-audit, ad-ldap-audit,
// ssh-host-inventory, winrm-inventory, image-trust). Non e' un plugin.
//
// # Fonte
//
// endoflife.date, API v1 (https://endoflife.date/docs/api/v1/): gratuita,
// senza chiave, dati con licenza MIT. Si usa solo la v1: la v0 e' deprecata.
// Un prodotto si chiede per slug (/api/v1/products/<slug>); gli alias
// (golang, redhat, windowsserver) rispondono con un 301 verso lo slug
// canonico. La libreria risolve prima gli alias noti dalla tabella embedded,
// segue il redirect solo sullo stesso host e sotto /api/v1/products/, e
// registra lo slug canonico letto dalla risposta.
//
// # Cache e tabella embedded
//
// Un prodotto letto resta in memoria per il TTL scelto dal chiamante. Se la
// fonte non risponde si usa la copia in memoria fino a 30 giorni, poi la
// tabella embedded (snapshot.json.gz, rigenerata con go generate), che
// contiene i prodotti che i plugin cercano davvero (sistemi operativi,
// server, runtime, CMS) e la mappa di tutti gli alias. Un prodotto che non e'
// nella tabella, con la fonte giu', e' un errore: chi chiama non deve
// concludere "supportato" per assenza di dati.
//
// # Confronto delle versioni
//
// I cicli di endoflife.date hanno nomi come "1.24", "2019", "8", "23h2-ac":
// CicloPer sceglie il ciclo il cui nome coincide con la versione o ne e' un
// prefisso seguito da "." o "-" (1.24.0 -> 1.24, 8.2 -> 8), preferendo il
// piu' lungo. Una versione che non corrisponde a nessun ciclo non ha esito:
// web-fingerprint, per esempio, non emette eol-software senza versione.
package eol

//go:generate go run ./internal/aggiorna

import (
	_ "embed"
	"errors"
	"regexp"
	"sync"
	"time"
)

const (
	urlAPI = "https://endoflife.date/api/v1"
	// EnvURL sostituisce la URL della API; esiste per i test.
	EnvURL = "EOL_API_URL"

	// TTLDefault e TTLMassimo valgono per il TTL della cache.
	TTLDefault = 24 * time.Hour
	TTLMassimo = 7 * 24 * time.Hour
	vecchiaMax = 30 * 24 * time.Hour

	maxCorpo     = 2 << 20 // il prodotto piu' grande oggi sta sotto i 100 KiB
	maxCicli     = 2000
	maxCampo     = 120
	maxRedirect  = 3
	prefissoPath = "/api/v1/products/"
	userAgent    = "checkmate-eol/0.1"

	// Origini di un prodotto.
	OrigineRete     = "rete"
	OrigineCache    = "cache"
	OrigineSnapshot = "snapshot"
)

// RegexSlug e' la forma di uno slug di endoflife.date.
var RegexSlug = regexp.MustCompile(`^[a-z0-9][a-z0-9.+_-]{0,63}$`)

// ErrSconosciuto: endoflife.date non conosce il prodotto (404).
var ErrSconosciuto = errors.New("prodotto sconosciuto a endoflife.date")

// Ciclo e' un ramo di rilascio di un prodotto.
type Ciclo struct {
	Nome      string `json:"name"`
	Etichetta string `json:"label,omitempty"`
	// Rilascio e FineSupporto sono date AAAA-MM-GG, vuote se ignote.
	Rilascio     string `json:"release_date,omitempty"`
	FineSupporto string `json:"eol_from,omitempty"`
	// Scaduto e' il flag della fonte (isEol), utile quando manca la data.
	Scaduto bool `json:"is_eol"`
	// FineEstesa e' la fine del supporto esteso a pagamento (ESU), se c'e'.
	FineEstesa string `json:"eoes_from,omitempty"`
	LTS        bool   `json:"is_lts,omitempty"`
	Mantenuto  bool   `json:"is_maintained"`
	// Ultima e' l'ultima versione del ciclo.
	Ultima string `json:"latest,omitempty"`
}

// Prodotto e' la scheda di un prodotto.
type Prodotto struct {
	Slug      string   `json:"slug"`
	Etichetta string   `json:"label,omitempty"`
	Alias     []string `json:"aliases,omitempty"`
	Cicli     []Ciclo  `json:"cycles"`
	// Origine: rete, cache o snapshot. Letto e' quando e' stato scaricato.
	Origine string    `json:"origin"`
	Letto   time.Time `json:"fetched_at"`
	// Avviso spiega perche' il prodotto non viene dalla rete, se non ne viene.
	Avviso string `json:"warning,omitempty"`
}

// Esito e' lo stato di una versione.
type Esito struct {
	Prodotto string `json:"product"`
	Ciclo    Ciclo  `json:"cycle"`
	// FuoriSupporto: la data di fine e' passata, o la fonte dice isEol.
	FuoriSupporto bool `json:"eol"`
	// GiorniOltre sono i giorni dalla fine del supporto (0 se ancora
	// supportato o se la data e' ignota).
	GiorniOltre int `json:"days_past_eol"`
	// SoloEstesa: fuori supporto ordinario ma ancora coperto da ESU.
	SoloEstesa bool `json:"extended_only,omitempty"`
}

// snapshotDati e' il contenuto di snapshot.json.gz.
type snapshotDati struct {
	Generato time.Time           `json:"generated_at"`
	Alias    map[string]string   `json:"aliases"`
	Prodotti map[string]Prodotto `json:"products"`
}

var (
	muCache sync.Mutex
	cache   = map[string]*Prodotto{} // slug canonico -> prodotto
	alias   = map[string]string{}    // alias imparati dai redirect
	adesso  = time.Now

	//go:embed snapshot.json.gz
	snapshotGz []byte
	snapOnce   sync.Once
	snap       *snapshotDati
	snapErr    error
)
