// Package cloudranges e' la libreria comune dei plugin che devono sapere se un
// IP appartiene a un cloud o a una CDN (surface-scope, dangling-dns,
// netblock-recon, edge-shield). Non e' un plugin.
//
// # Fonti
//
// Gli intervalli arrivano dagli elenchi pubblici dei provider:
//   - AWS: ip-ranges.json (servizio e regione per prefisso);
//   - GCP: cloud.json (Google Cloud per regione);
//   - Azure: ServiceTags_Public_<data>.json. Microsoft non pubblica una URL
//     stabile: il link del file del giorno si ricava dalla pagina di
//     download, e se la pagina cambia forma si ripiega sulla cache o sullo
//     snapshot;
//   - Cloudflare: ips-v4 e ips-v6 (testo, un prefisso per riga);
//   - Fastly: public-ip-list;
//   - Oracle Cloud: public_ip_ranges.json.
//
// # Cache e snapshot
//
// Un elenco scaricato resta in memoria per il TTL scelto dal chiamante: il
// processo subprocess del plugin serve piu' esecuzioni. Se il download fallisce
// si usa la copia in memoria fino a 30 giorni, poi lo snapshot embedded
// (snapshot.tsv.gz, rigenerato con go generate): Carica non fallisce mai per
// colpa della rete, ma ogni Fonte dice da dove viene l'elenco e con quale
// avviso. Lo snapshot di Azure tiene solo i tag regionali AzureCloud.<regione>,
// che coprono tutti gli IP pubblici di Azure; i tag dei singoli servizi
// arrivano solo dal download.
//
// # Sicurezza
//
// Tutto il traffico passa da netguard (enrich.Client). Le URL delle fonti
// sono fisse: CLOUDRANGES_BASE_URL le sostituisce solo per i test. Il link
// di Azure trovato nella pagina e' accettato solo su download.microsoft.com
// (o sull'host di CLOUDRANGES_BASE_URL). Corpi, numero di prefissi e
// lunghezza minima dei prefissi hanno un tetto: una fonte compromessa non puo'
// etichettare "tutta Internet" come cloud.
package cloudranges

//go:generate go run ./internal/aggiorna

import (
	_ "embed"
	"net/netip"
	"regexp"
	"sync"
	"time"
)

// Provider supportati.
const (
	AWS        = "aws"
	GCP        = "gcp"
	Azure      = "azure"
	Cloudflare = "cloudflare"
	Fastly     = "fastly"
	Oracle     = "oracle"
)

// Tutti sono i provider, nell'ordine in cui compaiono nelle Fonti.
var Tutti = []string{AWS, GCP, Azure, Cloudflare, Fastly, Oracle}

// Origini di un elenco.
const (
	OrigineRete     = "rete"
	OrigineCache    = "cache"
	OrigineSnapshot = "snapshot"
)

const (
	// EnvBaseURL sostituisce tutte le fonti con <base>/<provider>...; esiste
	// per i test. Non e' nella config dei nodi: chi modifica un workflow
	// potrebbe far credere "cloud" un IP qualsiasi.
	EnvBaseURL = "CLOUDRANGES_BASE_URL"

	// TTLDefault e TTLMassimo valgono per Opzioni.TTL.
	TTLDefault = 24 * time.Hour
	TTLMassimo = 7 * 24 * time.Hour
	// vecchiaMax: una copia scaduta si usa fino a qui se il download fallisce.
	vecchiaMax = 30 * 24 * time.Hour

	maxCorpo       = 16 << 20 // ip-ranges.json di AWS oggi sta sotto i 3 MiB
	maxCorpoAzure  = 32 << 20 // ServiceTags oggi circa 5 MiB
	maxPagina      = 2 << 20
	maxIntervalli  = 500000 // per provider; oggi Azure circa 110000
	maxEtichette   = 20     // per IP cercato
	minBitsIPv4    = 8
	minBitsIPv6    = 16
	maxCampo       = 80 // servizio e regione
	userAgent      = "checkmate-cloudranges/0.1"
	hostDownloadMS = "download.microsoft.com"
)

var (
	urlAWS        = "https://ip-ranges.amazonaws.com/ip-ranges.json"
	urlGCP        = "https://www.gstatic.com/ipranges/cloud.json"
	urlAzurePag   = "https://www.microsoft.com/en-us/download/details.aspx?id=56519"
	urlCloudflare = "https://www.cloudflare.com/ips-v4"
	urlCloudfl6   = "https://www.cloudflare.com/ips-v6"
	urlFastly     = "https://api.fastly.com/public-ip-list"
	urlOracle     = "https://docs.oracle.com/en-us/iaas/tools/public_ip_ranges.json"

	// linkAzure e' il link al file del giorno nella pagina di download.
	linkAzure = regexp.MustCompile(`https?://[A-Za-z0-9.\-:]+/[A-Za-z0-9/_\-.]*ServiceTags_Public_[0-9]{8}\.json`)
	// campoOK sono i caratteri ammessi in servizio e regione.
	campoOK = regexp.MustCompile(`^[A-Za-z0-9 _.\-()/]+$`)
)

// Intervallo e' un prefisso di un provider.
type Intervallo struct {
	Prefisso netip.Prefix
	Provider string
	// Servizio e Regione possono essere vuoti (Cloudflare, Fastly).
	Servizio string
	Regione  string
}

// Etichetta e' cio' che una ricerca dice di un IP.
type Etichetta struct {
	Provider string `json:"provider"`
	Servizio string `json:"service,omitempty"`
	Regione  string `json:"region,omitempty"`
	Prefisso string `json:"prefix"`
}

// Fonte descrive l'elenco di un provider usato da un Indice.
type Fonte struct {
	Provider string `json:"provider"`
	// Origine: rete, cache o snapshot.
	Origine    string    `json:"origin"`
	Versione   string    `json:"version,omitempty"`
	Letto      time.Time `json:"fetched_at"`
	Intervalli int       `json:"prefixes"`
	// Avviso spiega perche' l'elenco non viene dalla rete, se non ne viene.
	Avviso string `json:"warning,omitempty"`
}

// elenco e' l'elenco di un provider, come sta in cache.
type elenco struct {
	intervalli []Intervallo
	versione   string
	letto      time.Time
}

// Opzioni di Carica.
type Opzioni struct {
	// Provider da caricare; vuoto = Tutti.
	Provider []string
	// TTL della copia in memoria; 0 = TTLDefault, al massimo TTLMassimo.
	TTL time.Duration
	// SoloSnapshot non usa la rete: per i plugin che non devono uscire.
	SoloSnapshot bool
}

var (
	muCache sync.Mutex
	cache   = map[string]*elenco{} // provider -> elenco scaricato
	adesso  = time.Now

	snapOnce sync.Once
	snap     map[string]*elenco
	snapErr  error
)
