package main

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode"

	"go-va-continous-scanner/plugins/enrich"
)

const (
	urlShodan = "https://api.shodan.io"
	urlCensys = "https://api.platform.censys.io"
	// EnvURLShodan ed EnvURLCensys sostituiscono la base delle API; esistono
	// per i test e non sono nella config del nodo.
	EnvURLShodan = "INTERNET_SEARCH_SHODAN_URL"
	EnvURLCensys = "INTERNET_SEARCH_CENSYS_URL"

	provShodan = "shodan"
	provCensys = "censys"

	portaCandidati = "candidates"
	userAgent      = "checkmate-internet-search-discovery/0.1"

	maxQuery         = 10
	maxLungQuery     = 512
	creditiDefault   = 1
	creditiMassimo   = 100
	risultatiDefault = 1000
	risultatiMassimo = 10000
	perPagina        = 100
	maxRisposta      = 16 << 20
	maxRighe         = 2000
	maxNomiPerHost   = 20
	maxLungCampo     = 100
	maxPagineShodan  = 100
	maxTokenPagina   = 4096
	maxAvvisi        = 20
	stimaSenzaSaldo  = -1
	creditoPerPagina = 1
)

// Un limitatore per motore, globale al processo: Shodan ammette circa una
// richiesta al secondo, Censys poche al secondo sui piani piccoli.
var limiti = map[string]*enrich.Limitatore{
	provShodan: {Max: 1, Finestra: time.Second},
	provCensys: {Max: 1, Finestra: time.Second},
}

var orgValida = regexp.MustCompile(`^[A-Za-z0-9-]{1,64}$`)

type config struct {
	Provider     string   `json:"provider"`
	Queries      []string `json:"queries"`
	APIKeyEnv    string   `json:"api_key_env"`
	OrgIDEnv     string   `json:"org_id_env"`
	MaxCredits   int      `json:"max_credits"`
	MaxResults   int      `json:"max_results"`
	Hostnames    *bool    `json:"include_hostnames"`
	EstimateOnly bool     `json:"estimate_only"`
	TimeoutMs    int      `json:"timeout_ms"`
}

type opzioni struct {
	provider  string
	query     []string
	chiave    string
	org       string
	crediti   int
	risultati int
	nomi      bool
	stima     bool
	timeout   time.Duration
}

func leggiConfig(raw json.RawMessage) (opzioni, error) {
	var cfg config
	o := opzioni{nomi: true}
	if err := enrich.LeggiConfig(raw, &cfg); err != nil {
		return o, err
	}
	switch p := strings.ToLower(strings.TrimSpace(cfg.Provider)); p {
	case provShodan, provCensys:
		o.provider = p
	case "":
		return o, fmt.Errorf("provider mancante: shodan o censys")
	default:
		return o, fmt.Errorf("provider %q non valido (shodan, censys)", enrich.Tronca(cfg.Provider, 30))
	}
	if len(cfg.Queries) == 0 {
		return o, fmt.Errorf("queries mancante: indica almeno una query")
	}
	if len(cfg.Queries) > maxQuery {
		return o, fmt.Errorf("queries: %d query, al massimo %d", len(cfg.Queries), maxQuery)
	}
	viste := map[string]bool{}
	for i, q := range cfg.Queries {
		q = strings.TrimSpace(q)
		if q == "" || len(q) > maxLungQuery {
			return o, fmt.Errorf("queries[%d]: vuota o oltre %d caratteri", i, maxLungQuery)
		}
		if strings.IndexFunc(q, unicode.IsControl) >= 0 {
			return o, fmt.Errorf("queries[%d]: caratteri di controllo non ammessi", i)
		}
		if !viste[q] {
			viste[q] = true
			o.query = append(o.query, q)
		}
	}
	var err error
	if o.chiave, err = enrich.Chiave("api_key_env", cfg.APIKeyEnv, true); err != nil {
		return o, fmt.Errorf("%v: la chiave è del cliente (BYOK), il plugin non ne ha una sua", err)
	}
	if cfg.OrgIDEnv != "" {
		if o.provider != provCensys {
			return o, fmt.Errorf("org_id_env vale solo con provider censys")
		}
		if o.org, err = enrich.Chiave("org_id_env", cfg.OrgIDEnv, true); err != nil {
			return o, err
		}
		if !orgValida.MatchString(o.org) {
			return o, fmt.Errorf("la variabile indicata in org_id_env non contiene un ID di organizzazione valido")
		}
	}
	if o.crediti, err = enrich.Intervallo("max_credits", cfg.MaxCredits, creditiDefault, 1, creditiMassimo); err != nil {
		return o, err
	}
	if o.risultati, err = enrich.Intervallo("max_results", cfg.MaxResults, risultatiDefault, 1, risultatiMassimo); err != nil {
		return o, err
	}
	if cfg.Hostnames != nil {
		o.nomi = *cfg.Hostnames
	}
	if cfg.EstimateOnly && o.provider != provShodan {
		return o, fmt.Errorf("estimate_only vale solo con provider shodan: Censys non ha un conteggio gratuito")
	}
	o.stima = cfg.EstimateOnly
	if o.timeout, err = enrich.Timeout(cfg.TimeoutMs); err != nil {
		return o, err
	}
	return o, nil
}
