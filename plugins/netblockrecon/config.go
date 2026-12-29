package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"go-va-continous-scanner/plugins/cloudranges"
	"go-va-continous-scanner/plugins/enrich"
)

type config struct {
	// Seeds: "AS64500", "203.0.113.0/24", "203.0.113.7", "org:Example".
	// Vuoto = dalla porta seeds.
	Seeds    []string `json:"seeds"`
	SeedPath string   `json:"seed_path"`
	// PTR (default true) risolve il reverse DNS degli indirizzi.
	PTR *bool `json:"ptr"`
	// PTRMaxPrefix: si enumerano i prefissi IPv4 da /PTRMaxPrefix in giu'
	// (default 22, cioe' al massimo 1024 indirizzi per prefisso).
	PTRMaxPrefix int `json:"ptr_max_prefix"`
	// TLSSans (default false) apre un handshake TLS verso ogni indirizzo
	// enumerato e ne legge i SAN.
	TLSSans bool `json:"tls_sans"`
	TLSPort int  `json:"tls_port"`
	// IPv6 (default true) tiene i prefissi IPv6 annunciati.
	IPv6 *bool `json:"include_ipv6"`
	// RDAP (default true) legge il blocco registrato di ogni prefisso.
	RDAP           *bool    `json:"rdap"`
	CloudProviders []string `json:"cloud_providers"`
	CloudOffline   bool     `json:"cloud_ranges_offline"`
	Resolver       string   `json:"resolver"`
	Iterate        bool     `json:"iterate"`
	MaxPrefixes    int      `json:"max_prefixes"`
	MaxIPs         int      `json:"max_ips"`
	MaxTLS         int      `json:"max_tls"`
	MaxRDAP        int      `json:"max_rdap"`
	Concurrency    int      `json:"concurrency"`
	QueryTimeoutMs int      `json:"query_timeout_ms"`
	TimeoutMs      int      `json:"timeout_ms"`
}

// file di sistema, sostituibile nei test.
var resolvConf = "/etc/resolv.conf"

// caricaCloud carica gli elenchi dei provider (rete, poi cache e snapshot).
// I test la sostituiscono.
var caricaCloud = func(ctx context.Context, offline bool, provider []string) (etichettatore, []cloudranges.Fonte, error) {
	idx, err := cloudranges.Carica(ctx, cloudranges.Opzioni{Provider: provider, SoloSnapshot: offline})
	if err != nil {
		return nil, nil, err
	}
	return idx, idx.Fonti(), nil
}

// etichettatore da' le etichette cloud di un IP (un *cloudranges.Indice).
type etichettatore interface {
	Cerca(ip netip.Addr) []cloudranges.Etichetta
}

// opzioni e' la config validata.
type opzioni struct {
	semi        []seme
	ptr         bool
	ptrMax      int
	tls         bool
	tlsPorta    int
	ipv6        bool
	rdap        bool
	provider    []string
	offline     bool
	resolver    string
	iterate     bool
	maxPrefissi int
	maxIP       int
	maxTLS      int
	maxRDAP     int
	concorrenza int
	timeoutQ    time.Duration
	timeout     time.Duration
}

func leggiConfig(raw json.RawMessage) (config, opzioni, error) {
	var cfg config
	o := opzioni{ptr: true, ipv6: true, rdap: true}
	if err := enrich.LeggiConfig(raw, &cfg); err != nil {
		return cfg, o, err
	}
	if len(cfg.Seeds) > maxSemi {
		return cfg, o, fmt.Errorf("seeds: al massimo %d semi", maxSemi)
	}
	for _, s := range cfg.Seeds {
		x, err := validaSeme(s)
		if err != nil {
			return cfg, o, err
		}
		o.semi = aggiungiSeme(o.semi, x)
	}
	if cfg.PTR != nil {
		o.ptr = *cfg.PTR
	}
	if cfg.IPv6 != nil {
		o.ipv6 = *cfg.IPv6
	}
	if cfg.RDAP != nil {
		o.rdap = *cfg.RDAP
	}
	o.tls, o.offline, o.iterate = cfg.TLSSans, cfg.CloudOffline, cfg.Iterate
	var err error
	if o.ptrMax, err = enrich.Intervallo("ptr_max_prefix", cfg.PTRMaxPrefix, ptrMaxDefault, ptrMaxMinimo, 32); err != nil {
		return cfg, o, err
	}
	if o.tlsPorta, err = enrich.Intervallo("tls_port", cfg.TLSPort, 443, 1, 65535); err != nil {
		return cfg, o, err
	}
	if !o.tls && cfg.TLSPort != 0 {
		return cfg, o, fmt.Errorf("tls_port serve solo con tls_sans attivo")
	}
	if !o.ptr && !o.tls && cfg.PTRMaxPrefix != 0 {
		return cfg, o, fmt.Errorf("ptr_max_prefix serve solo con ptr o tls_sans attivi")
	}
	if len(cfg.CloudProviders) > 0 {
		if o.provider, _, err = (cloudranges.Opzioni{Provider: cfg.CloudProviders}).Valida(); err != nil {
			return cfg, o, err
		}
	}
	if strings.TrimSpace(cfg.Resolver) != "" {
		if !o.ptr {
			return cfg, o, fmt.Errorf("resolver serve solo con ptr attivo")
		}
		if o.resolver, err = ValidaResolver(cfg.Resolver); err != nil {
			return cfg, o, err
		}
	}
	if o.maxPrefissi, err = enrich.Intervallo("max_prefixes", cfg.MaxPrefixes, maxPrefissiDefault, 1, maxPrefissiMassimo); err != nil {
		return cfg, o, err
	}
	if o.maxIP, err = enrich.Intervallo("max_ips", cfg.MaxIPs, maxIPDefault, 1, maxIPMassimo); err != nil {
		return cfg, o, err
	}
	if o.maxTLS, err = enrich.Intervallo("max_tls", cfg.MaxTLS, maxTLSDefault, 1, maxTLSMassimo); err != nil {
		return cfg, o, err
	}
	if o.maxRDAP, err = enrich.Intervallo("max_rdap", cfg.MaxRDAP, maxRDAPDefault, 1, maxRDAPMassimo); err != nil {
		return cfg, o, err
	}
	if o.concorrenza, err = enrich.Intervallo("concurrency", cfg.Concurrency, concorrenzaDefault, 1, concorrenzaMassima); err != nil {
		return cfg, o, err
	}
	if o.timeoutQ, err = durata("query_timeout_ms", cfg.QueryTimeoutMs, queryTimeoutDefault, queryTimeoutMassimo); err != nil {
		return cfg, o, err
	}
	if o.timeout, err = durata("timeout_ms", cfg.TimeoutMs, timeoutDefault, timeoutMassimo); err != nil {
		return cfg, o, err
	}
	return cfg, o, nil
}

func durata(campo string, ms int, def, max time.Duration) (time.Duration, error) {
	if ms < 0 || time.Duration(ms)*time.Millisecond > max {
		return 0, fmt.Errorf("%s %d fuori scala (1-%d)", campo, ms, max.Milliseconds())
	}
	if ms == 0 {
		return def, nil
	}
	return time.Duration(ms) * time.Millisecond, nil
}
