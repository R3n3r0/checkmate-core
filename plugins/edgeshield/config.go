package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"time"

	"go-va-continous-scanner/plugins/enrich"
	"go-va-continous-scanner/plugins/netguard"
)

type config struct {
	// Hosts sono i nomi da esaminare. Vuoto = dalla porta hosts.
	Hosts    []string `json:"hosts"`
	HostPath string   `json:"host_path"`
	// Origins sono IP candidati come origine, in piu' a quelli della porta
	// origins.
	Origins []string `json:"origins"`
	// Scheme e Port del sito. Default https e 443 (80 con http).
	Scheme string `json:"scheme"`
	Port   int    `json:"port"`
	// OriginCheck prova gli IP candidati (default true).
	OriginCheck *bool `json:"origin_check"`
	// RangesOffline usa solo gli elenchi incorporati.
	RangesOffline bool `json:"ranges_offline"`
	MaxHosts      int  `json:"max_hosts"`
	MaxOrigins    int  `json:"max_origins"`
	// MaxProbes e' il tetto delle coppie nome-origine provate.
	MaxProbes        int `json:"max_probes"`
	Concurrency      int `json:"concurrency"`
	RequestTimeoutMs int `json:"request_timeout_ms"`
	TimeoutMs        int `json:"timeout_ms"`
}

const (
	kindEdge           = "edge-exposure"
	hostDefault        = 100
	maxHost            = 500
	originiDefault     = 64
	maxOrigini         = 256
	probeDefault       = 500
	maxProbe           = 2000
	concorrenzaDefault = 4
	maxConcorrenza     = 16
	timeoutRichDef     = 8 * time.Second
	timeoutRichMax     = 30 * time.Second
	timeoutDefault     = 3 * time.Minute
	timeoutMassimo     = 10 * time.Minute
	timeoutDNS         = 5 * time.Second
	maxIndirizzi       = 16
	maxCorpo           = 256 << 10
	maxHeader          = 64 << 10
	maxValori          = 20000
	maxProfondita      = 5
	maxAvvisi          = 50
	maxLunghezzaNome   = 253
	minCorpoNorm       = 32
	userAgent          = "Mozilla/5.0 (compatible; checkmate-edge-shield/0.1)"
)

var (
	nomeValido = regexp.MustCompile(`^[A-Za-z0-9_]([A-Za-z0-9_-]*[A-Za-z0-9_])?(\.[A-Za-z0-9_]([A-Za-z0-9_-]*[A-Za-z0-9_])?)+$`)
	reTitolo   = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)
	reCifre    = regexp.MustCompile(`[0-9]+`)
	reToken    = regexp.MustCompile(`[a-z0-9_+/=-]{24,}`)
	reSpazi    = regexp.MustCompile(`\s+`)
)

// risolutore e' la parte di net.Resolver che serve. I test lo sostituiscono.
type risolutore interface {
	LookupCNAME(ctx context.Context, host string) (string, error)
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

var nuovoRisolutore = func() risolutore {
	d := netguard.Dialer(timeoutDNS)
	return &net.Resolver{PreferGo: true, Dial: d.DialContext}
}

// dial apre le connessioni HTTP. I test lo sostituiscono per far rispondere
// indirizzi diversi da server locali diversi.
var dial = func(ctx context.Context, network, addr string, timeout time.Duration) (net.Conn, error) {
	return netguard.Dialer(timeout).DialContext(ctx, network, addr)
}

// opzioni e' la config validata.
type opzioni struct {
	Schema      string
	Porta       int
	Origini     bool
	Offline     bool
	MaxHost     int
	MaxOrigini  int
	MaxProbe    int
	Paralleli   int
	TimeoutRich time.Duration
	Timeout     time.Duration
}

func leggiConfig(raw json.RawMessage) (config, error) {
	var cfg config
	return cfg, enrich.LeggiConfig(raw, &cfg)
}

func valida(cfg config) (opzioni, error) {
	o := opzioni{Schema: "https", Origini: cfg.OriginCheck == nil || *cfg.OriginCheck, Offline: cfg.RangesOffline}
	switch s := strings.ToLower(strings.TrimSpace(cfg.Scheme)); s {
	case "", "https":
	case "http":
		o.Schema = "http"
	default:
		return o, fmt.Errorf("scheme %q non ammesso: https o http", tronca(s, 20))
	}
	if cfg.Port < 0 || cfg.Port > 65535 {
		return o, fmt.Errorf("port %d fuori intervallo (1-65535)", cfg.Port)
	}
	o.Porta = cfg.Port
	if o.Porta == 0 {
		o.Porta = 443
		if o.Schema == "http" {
			o.Porta = 80
		}
	}
	if len(cfg.Hosts) > maxHost {
		return o, fmt.Errorf("hosts: al massimo %d nomi", maxHost)
	}
	if len(cfg.Origins) > maxOrigini {
		return o, fmt.Errorf("origins: al massimo %d IP", maxOrigini)
	}
	for _, s := range cfg.Origins {
		if _, err := netip.ParseAddr(strings.Trim(strings.TrimSpace(s), "[]")); err != nil {
			return o, fmt.Errorf("origins: %q non e' un indirizzo IP", tronca(s, 60))
		}
	}
	for _, h := range cfg.Hosts {
		if _, ok := nomeDa(h); !ok {
			return o, fmt.Errorf("hosts: %q non e' un nome valido", tronca(h, 80))
		}
	}
	var err error
	if o.MaxHost, err = enrich.Intervallo("max_hosts", cfg.MaxHosts, hostDefault, 1, maxHost); err != nil {
		return o, err
	}
	if o.MaxOrigini, err = enrich.Intervallo("max_origins", cfg.MaxOrigins, originiDefault, 1, maxOrigini); err != nil {
		return o, err
	}
	if o.MaxProbe, err = enrich.Intervallo("max_probes", cfg.MaxProbes, probeDefault, 1, maxProbe); err != nil {
		return o, err
	}
	if o.Paralleli, err = enrich.Intervallo("concurrency", cfg.Concurrency, concorrenzaDefault, 1, maxConcorrenza); err != nil {
		return o, err
	}
	if cfg.RequestTimeoutMs < 0 || time.Duration(cfg.RequestTimeoutMs)*time.Millisecond > timeoutRichMax {
		return o, fmt.Errorf("request_timeout_ms %d fuori scala (1-%d)", cfg.RequestTimeoutMs, timeoutRichMax.Milliseconds())
	}
	o.TimeoutRich = timeoutRichDef
	if cfg.RequestTimeoutMs > 0 {
		o.TimeoutRich = time.Duration(cfg.RequestTimeoutMs) * time.Millisecond
	}
	if cfg.TimeoutMs < 0 || time.Duration(cfg.TimeoutMs)*time.Millisecond > timeoutMassimo {
		return o, fmt.Errorf("timeout_ms %d fuori scala (1-%d)", cfg.TimeoutMs, timeoutMassimo.Milliseconds())
	}
	o.Timeout = timeoutDefault
	if cfg.TimeoutMs > 0 {
		o.Timeout = time.Duration(cfg.TimeoutMs) * time.Millisecond
	}
	return o, nil
}

// nomeDa riduce un valore a un nome DNS: un nome, host:porta o una URL. Gli
// IP non sono nomi: senza un nome non c'e' SNI ne' Host da confrontare.
func nomeDa(s string) (string, bool) {
	s = strings.TrimSpace(s)
	if s == "" || len(s) > 2048 {
		return "", false
	}
	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		if err != nil {
			return "", false
		}
		s = u.Hostname()
	} else if h, _, err := net.SplitHostPort(s); err == nil {
		s = h
	}
	s = strings.ToLower(strings.TrimSuffix(strings.TrimPrefix(s, "*."), "."))
	if _, err := netip.ParseAddr(s); err == nil {
		return "", false
	}
	if len(s) > maxLunghezzaNome || !nomeValido.MatchString(s) {
		return "", false
	}
	return s, true
}
