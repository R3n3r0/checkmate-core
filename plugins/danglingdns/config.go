package main

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"go-va-continous-scanner/plugins/cloudranges"
)

type config struct {
	// Hosts sono i nomi da controllare. Vuoto = dal dato in ingresso.
	Hosts    []string `json:"hosts"`
	HostPath string   `json:"host_path"`
	// Checks: ns, mx, a. Vuoto = ns e mx; a va chiesto e richiede cloud_assets.
	Checks []string `json:"checks"`
	// Resolver "ip:porta" del resolver ricorsivo. Vuoto = di sistema.
	Resolver string `json:"resolver"`
	// CloudProviders sono i provider i cui IP si considerano riassegnabili.
	// Default aws, gcp, azure, oracle: le CDN hanno IP condivisi.
	CloudProviders []string `json:"cloud_providers"`
	// ProbePorts: porte TCP provate sugli IP cloud. Default 80 e 443.
	ProbePorts []int `json:"probe_ports"`
	// CloudRangesOffline usa solo lo snapshot incorporato degli elenchi cloud.
	CloudRangesOffline bool `json:"cloud_ranges_offline"`
	Concurrency        int  `json:"concurrency"`
	MaxHosts           int  `json:"max_hosts"`
	// MaxRDAP: domini verificabili via RDAP per esecuzione.
	MaxRDAP        int `json:"max_rdap"`
	QueryTimeoutMs int `json:"query_timeout_ms"`
	TimeoutMs      int `json:"timeout_ms"`
}

const (
	kindDangling = "dangling-dns"

	concorrenzaDefault = 10
	concorrenzaMassima = 50
	maxHostDefault     = 200
	maxHostMassimo     = 1000
	maxRDAPDefault     = 50
	maxRDAPMassimo     = 200
	timeoutDefault     = 2 * time.Minute
	timeoutMassimo     = 10 * time.Minute
	timeoutQueryDef    = 3 * time.Second
	timeoutQueryMax    = 10 * time.Second
	dimensioneEDNS     = 4096
	maxNSPerZona       = 13
	maxMX              = 10
	maxIndirizzi       = 16
	maxPorte           = 4
	maxProfondita      = 8
	maxValoriIngresso  = 50000
	userAgent          = "checkmate-dangling-dns/0.1"
)

var (
	controlliNoti    = []string{"ns", "mx", "a"}
	controlliDefault = []string{"ns", "mx"}
	providerDefault  = []string{cloudranges.AWS, cloudranges.GCP, cloudranges.Azure, cloudranges.Oracle}
)

// file di sistema, sostituibile nei test.
var resolvConf = "/etc/resolv.conf"

// caricaCloud carica gli elenchi dei provider (rete, poi cache e snapshot).
// I test la sostituiscono.
var caricaCloud = func(ctx context.Context, offline bool, provider []string) (etichettatore, []string, error) {
	idx, err := cloudranges.Carica(ctx, cloudranges.Opzioni{Provider: provider, SoloSnapshot: offline})
	if err != nil {
		return nil, nil, err
	}
	return idx, idx.Avvisi(), nil
}

func leggiConfig(raw json.RawMessage) (config, error) {
	var cfg config
	if len(raw) > 0 {
		dec := json.NewDecoder(strings.NewReader(string(raw)))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&cfg); err != nil {
			return cfg, fmt.Errorf("config non valida: %w", err)
		}
	}
	if cfg.Concurrency == 0 {
		cfg.Concurrency = concorrenzaDefault
	}
	if cfg.Concurrency < 1 || cfg.Concurrency > concorrenzaMassima {
		return cfg, fmt.Errorf("concurrency %d fuori scala (1-%d)", cfg.Concurrency, concorrenzaMassima)
	}
	if cfg.MaxHosts == 0 {
		cfg.MaxHosts = maxHostDefault
	}
	if cfg.MaxHosts < 1 || cfg.MaxHosts > maxHostMassimo {
		return cfg, fmt.Errorf("max_hosts %d fuori scala (1-%d)", cfg.MaxHosts, maxHostMassimo)
	}
	if cfg.MaxRDAP == 0 {
		cfg.MaxRDAP = maxRDAPDefault
	}
	if cfg.MaxRDAP < 1 || cfg.MaxRDAP > maxRDAPMassimo {
		return cfg, fmt.Errorf("max_rdap %d fuori scala (1-%d)", cfg.MaxRDAP, maxRDAPMassimo)
	}
	if cfg.TimeoutMs < 0 || time.Duration(cfg.TimeoutMs)*time.Millisecond > timeoutMassimo {
		return cfg, fmt.Errorf("timeout_ms %d fuori scala (1-%d)", cfg.TimeoutMs, timeoutMassimo.Milliseconds())
	}
	if cfg.QueryTimeoutMs < 0 || time.Duration(cfg.QueryTimeoutMs)*time.Millisecond > timeoutQueryMax {
		return cfg, fmt.Errorf("query_timeout_ms %d fuori scala (1-%d)", cfg.QueryTimeoutMs, timeoutQueryMax.Milliseconds())
	}
	if len(cfg.Hosts) > maxHostMassimo {
		return cfg, fmt.Errorf("hosts: al massimo %d nomi", maxHostMassimo)
	}
	if len(cfg.Checks) == 0 {
		cfg.Checks = append([]string{}, controlliDefault...)
	}
	visti := map[string]bool{}
	for i, c := range cfg.Checks {
		c = strings.ToLower(strings.TrimSpace(c))
		ok := false
		for _, x := range controlliNoti {
			ok = ok || x == c
		}
		if !ok || visti[c] {
			return cfg, fmt.Errorf("checks: %q non valido o ripetuto (ammessi %s)", tronca(c, 20), strings.Join(controlliNoti, ", "))
		}
		visti[c] = true
		cfg.Checks[i] = c
	}
	if len(cfg.CloudProviders) == 0 {
		cfg.CloudProviders = append([]string{}, providerDefault...)
	}
	if _, _, err := (cloudranges.Opzioni{Provider: cfg.CloudProviders}).Valida(); err != nil {
		return cfg, fmt.Errorf("cloud_providers: %w", err)
	}
	for i, p := range cfg.CloudProviders {
		cfg.CloudProviders[i] = strings.ToLower(strings.TrimSpace(p))
	}
	if len(cfg.ProbePorts) == 0 {
		cfg.ProbePorts = []int{80, 443}
	}
	if len(cfg.ProbePorts) > maxPorte {
		return cfg, fmt.Errorf("probe_ports: al massimo %d porte", maxPorte)
	}
	for _, p := range cfg.ProbePorts {
		if p < 1 || p > 65535 {
			return cfg, fmt.Errorf("probe_ports: porta %d fuori scala (1-65535)", p)
		}
	}
	if strings.TrimSpace(cfg.Resolver) != "" {
		r, err := ValidaResolver(cfg.Resolver)
		if err != nil {
			return cfg, err
		}
		cfg.Resolver = r
	}
	return cfg, nil
}
