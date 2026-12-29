package main

import (
	"fmt"
	"regexp"
	"strings"

	"encoding/json"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/cloudranges"
	"go-va-continous-scanner/plugins/findingkit"
)

type config struct {
	// Domains: suffissi di dominio nello scope (example.com vale anche per
	// tutti i suoi sottodomini).
	Domains []string `json:"domains"`
	// CIDRs: reti IPv4/IPv6 nello scope.
	CIDRs []string `json:"cidrs"`
	// Exclude: nomi esatti, domini (*.example.com), IP o CIDR esclusi. Vincono
	// su domains e cidrs.
	Exclude []string `json:"exclude"`
	// ExcludeProviders: IP dei provider indicati (cloudranges) sempre fuori,
	// anche se in cidrs: tipicamente le CDN, i cui IP sono condivisi.
	ExcludeProviders []string `json:"exclude_providers"`
	// Labels da' un nome alla provenienza di ogni porta, es.
	// {"sources":"crt.sh","sources_b":"aws"}. Default: il nome della porta.
	Labels map[string]string `json:"labels"`
	// DeriveURLs aggiunge https://<nome> per i nomi nello scope senza URL.
	DeriveURLs bool `json:"derive_urls"`
	// Iterate (default true): un giro a valle per host sulla porta host.
	Iterate *bool `json:"iterate"`
	// MaxItems: host nello scope oltre i quali il nodo fallisce. Default e
	// massimo 1000, il tetto dei giri dell'engine.
	MaxItems int `json:"max_items"`
	// ExpectedInputs: porte di discovery (sources, sources_b, sources_c,
	// search) che devono essere arrivate perche' i finding shadow-asset siano emessi.
	ExpectedInputs int `json:"expected_inputs"`
	// ShadowSeverity: gravita' dei finding shadow-asset. Default medium.
	ShadowSeverity string `json:"shadow_severity"`
	// CloudLabels (default true) etichetta gli IP con provider, servizio e
	// regione dallo snapshot di cloudranges.
	CloudLabels *bool `json:"cloud_labels"`
}

const (
	kindShadow = "shadow-asset"

	portaSorgenti  = "sources"
	portaSorgentiB = "sources_b"
	portaSorgentiC = "sources_c"
	// portaRicerca riceve i bersagli di internet-search-discovery: e' di tipo
	// unscoped, che l'host collega solo a un'altra porta unscoped. Quello che
	// una ricerca su Shodan o Censys attribuisce a una query puo' essere di
	// chiunque, e da qui passa solo cio' che e' nello scope.
	portaRicerca    = "search"
	portaInventario = "inventory"
	portaHost       = "host"

	maxItemsDefault = 1000
	maxDomini       = 200
	maxReti         = 200
	maxEsclusioni   = 500
	// maxCandidati e' il tetto dei valori letti dalle porte di discovery:
	// oltre, l'elenco e' incompleto e i finding non si emettono.
	maxCandidati     = 20000
	maxVociInv       = 50000
	maxFuoriScope    = 5000
	maxURL           = 5000
	maxRigheRender   = 2000
	maxProfondita    = 8
	maxLungValore    = 2048
	maxEtichetteIP   = 5
	minBitsIPv4      = 8
	minBitsIPv6      = 16
	maxLungEtichetta = 40
)

var portePlurali = []string{portaSorgenti, portaSorgentiB, portaSorgentiC, portaRicerca}

// etichettaOK sono i caratteri ammessi nelle etichette di provenienza.
var etichettaOK = regexp.MustCompile(`^[A-Za-z0-9._:-]+$`)

func leggiConfig(raw json.RawMessage) (config, error) {
	var cfg config
	if err := findingkit.LeggiConfig(raw, &cfg); err != nil {
		return cfg, err
	}
	if len(cfg.Domains) > maxDomini {
		return cfg, fmt.Errorf("domains: al massimo %d voci", maxDomini)
	}
	if len(cfg.CIDRs) > maxReti {
		return cfg, fmt.Errorf("cidrs: al massimo %d voci", maxReti)
	}
	if len(cfg.Exclude) > maxEsclusioni {
		return cfg, fmt.Errorf("exclude: al massimo %d voci", maxEsclusioni)
	}
	if len(cfg.ExcludeProviders) > len(cloudranges.Tutti) {
		return cfg, fmt.Errorf("exclude_providers: al massimo %d voci", len(cloudranges.Tutti))
	}
	for p, l := range cfg.Labels {
		valida := false
		for _, x := range portePlurali {
			valida = valida || x == p
		}
		if !valida {
			return cfg, fmt.Errorf("labels: porta %q sconosciuta (ammesse %s)", tronca(p, 40), strings.Join(portePlurali, ", "))
		}
		if len(l) > maxLungEtichetta || !etichettaOK.MatchString(l) {
			return cfg, fmt.Errorf("labels: etichetta di %s non valida (lettere, cifre, . _ : -, al massimo %d caratteri)", p, maxLungEtichetta)
		}
	}
	if cfg.MaxItems == 0 {
		cfg.MaxItems = maxItemsDefault
	}
	if cfg.MaxItems < 1 || cfg.MaxItems > maxItemsDefault {
		return cfg, fmt.Errorf("max_items %d fuori scala (1-%d)", cfg.MaxItems, maxItemsDefault)
	}
	if cfg.ExpectedInputs == 0 {
		cfg.ExpectedInputs = 1
	}
	if cfg.ExpectedInputs < 1 || cfg.ExpectedInputs > len(portePlurali) {
		return cfg, fmt.Errorf("expected_inputs %d fuori scala (1-%d)", cfg.ExpectedInputs, len(portePlurali))
	}
	switch cfg.ShadowSeverity = strings.ToLower(strings.TrimSpace(cfg.ShadowSeverity)); cfg.ShadowSeverity {
	case "":
		cfg.ShadowSeverity = string(plugincontract.SeverityMedium)
	case "info", "low", "medium", "high":
	default:
		return cfg, fmt.Errorf("shadow_severity %q non ammessa: info, low, medium o high", tronca(cfg.ShadowSeverity, 20))
	}
	return cfg, nil
}
