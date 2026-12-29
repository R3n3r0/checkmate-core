package conoscenza

import (
	"strings"

	"go-va-continous-scanner/services/relazioni"
	"gorm.io/gorm"
)

// Variabili d'ambiente del layer di conoscenza. Sono configurazione
// dell'amministratore/operatore (come l'endpoint LLM), non della config del
// nodo: l'endpoint e la chiave non arrivano mai da un workflow. Endpoint vuoto
// = vettoriale OFF, comportamento identico a oggi.
const (
	// EnvEmbeddingsEndpoint è il base URL OpenAI-compatibile PRIVATO degli
	// embeddings (SSRF-safe, validato come l'LLM). Vuoto = vettoriale spento.
	EnvEmbeddingsEndpoint = "CHECKMATE_EMBEDDINGS_ENDPOINT"
	// EnvEmbeddingsModello è il modello di embeddings (entra nella versione dei
	// vettori: modelli diversi non sono confrontabili).
	EnvEmbeddingsModello = "CHECKMATE_EMBEDDINGS_MODEL"
	// EnvEmbeddingsAPIKey è la chiave dell'endpoint (facoltativa per un endpoint
	// locale). Non va mai messa in log.
	EnvEmbeddingsAPIKey = "CHECKMATE_EMBEDDINGS_API_KEY"
	// EnvEmbeddingsAllowHTTP ammette un endpoint http (solo loopback/rete
	// privata), come allow_http dell'LLM. "1" per attivarlo.
	EnvEmbeddingsAllowHTTP = "CHECKMATE_EMBEDDINGS_ALLOW_HTTP"
	// EnvAdapterVettoriale sceglie l'adapter vettoriale registrato (default:
	// AdapterDefault, locale).
	EnvAdapterVettoriale = "CHECKMATE_CONOSCENZA_ADAPTER"
)

// ConfigDaEnv compone la Config degli embeddings dalle variabili d'ambiente.
// Con l'endpoint vuoto il vettoriale è OFF (fail-open: il layer è un no-op).
func ConfigDaEnv(getenv func(string) string) Config {
	return Config{
		Endpoint:  strings.TrimSpace(getenv(EnvEmbeddingsEndpoint)),
		APIKey:    getenv(EnvEmbeddingsAPIKey),
		Modello:   strings.TrimSpace(getenv(EnvEmbeddingsModello)),
		AllowHTTP: getenv(EnvEmbeddingsAllowHTTP) == "1",
	}
}

// IngeritoreSoloGrafo è l'ingeritore di default: materializza il grafo sullo
// store delle relazioni e tiene il vettoriale SPENTO. Lo usa chi non configura
// la conoscenza (services/flow senza wiring, i test), così il comportamento
// resta identico a oggi.
func IngeritoreSoloGrafo(db *gorm.DB) *Ingeritore {
	store := relazioni.NewStore(db)
	return NuovoIngeritore(store, NuovoGrafoRelazioni(store), indiceSpento{})
}

// NuovoIngeritoreDaConfig costruisce l'ingeritore completo per il wiring
// d'avvio: grafo sempre attivo (store delle relazioni + adattatore di lettura)
// e indice vettoriale secondo adapter/cfg. A vettoriale spento (cfg senza
// endpoint) l'indice è un no-op e il comportamento è identico a oggi. Un adapter
// sconosciuto è un errore di configurazione (non di disponibilità).
func NuovoIngeritoreDaConfig(db *gorm.DB, adapter string, cfg Config) (*Ingeritore, error) {
	store := relazioni.NewStore(db)
	vett, err := NuovoIndice(adapter, cfg, db)
	if err != nil {
		return nil, err
	}
	return NuovoIngeritore(store, NuovoGrafoRelazioni(store), vett), nil
}
