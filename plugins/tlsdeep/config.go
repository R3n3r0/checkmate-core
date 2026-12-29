package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"regexp"
	"time"

	"go-va-continous-scanner/plugins/enrich"
)

type config struct {
	// Host, hostname, IP o URL. Vuoto = dal dato in ingresso.
	Host     string `json:"host"`
	HostPath string `json:"host_path"`
	// Ports: le porte da esaminare. Vuoto = quella della URL, o 443.
	Ports []int `json:"ports"`
	// StartTLS forza il servizio di una porta ("2525": "smtp").
	StartTLS map[string]string `json:"starttls"`
	// SNI presentato. Vuoto = l'host, se non e' un IP.
	SNI string `json:"sni"`
	// Versions da enumerare. Vuoto = tutte.
	Versions []string `json:"versions"`
	// AllAddresses esamina tutti gli A/AAAA (default true).
	AllAddresses *bool `json:"all_addresses"`
	MaxAddresses int   `json:"max_addresses"`
	// MaxHandshakes per indirizzo e porta.
	MaxHandshakes int `json:"max_handshakes"`
	// DelayMs e' la pausa fra due handshake.
	DelayMs int `json:"delay_ms"`
	// JARM calcola l'impronta (default true, solo TLS implicito).
	JARM *bool `json:"jarm"`
	// Revocation controlla la revoca del certificato (default true).
	Revocation *bool `json:"revocation"`
	// SSLBL confronta il certificato con la SSL Blacklist di abuse.ch.
	SSLBL       bool   `json:"sslbl"`
	SSLBLKeyEnv string `json:"sslbl_key_env"`
	// HandshakeTimeoutMs per connessione. TimeoutMs per l'intera esecuzione.
	HandshakeTimeoutMs int `json:"handshake_timeout_ms"`
	TimeoutMs          int `json:"timeout_ms"`
}

const (
	kindCipher     = "tls-cipher"
	kindProtocollo = "tls-protocol"
	kindRevoca     = "tls-revocation"
	kindIntel      = "threat-intel"

	maxPorte              = 10
	indirizziDefault      = 4
	maxIndirizzi          = 16
	handshakeDefault      = 150
	maxHandshake          = 400
	minHandshake          = 20
	maxPausaMs            = 2000
	timeoutHSDefault      = 5 * time.Second
	timeoutHSMassimo      = 30 * time.Second
	timeoutDefault        = 5 * time.Minute
	timeoutMassimo        = 15 * time.Minute
	timeoutDNS            = 5 * time.Second
	maxLunghezzaNome      = 253
	maxErroriProtocollo   = 3
	userAgent             = "checkmate-tls-deep/0.1"
	portaDefault          = 443
	maxFindingPerKind     = 500
	maxRigheTabella       = 2000
	maxAvvisi             = 50
	maxLunghezzaIngressoH = 2048
)

var nomeVariabile = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)

var nomeValido = regexp.MustCompile(`^[A-Za-z0-9_]([A-Za-z0-9_-]*[A-Za-z0-9_])?(\.[A-Za-z0-9_]([A-Za-z0-9_-]*[A-Za-z0-9_])?)*\.?$`)

// errBudget: il tetto di handshake per indirizzo e' stato raggiunto.
var errBudget = errors.New("tetto di handshake raggiunto")

// risolvi e' sostituibile nei test.
var risolvi = func(ctx context.Context, nome string) ([]netip.Addr, error) {
	return enrich.RisolviIP(ctx, enrich.RisolutoreNetguard(timeoutDNS), nome, timeoutDNS, maxIndirizzi)
}

// adesso e' sostituibile nei test.
var adesso = time.Now

// opzioni e' la config validata.
type opzioni struct {
	Porte       []int
	Servizi     map[int]string
	SNI         string
	Versioni    []uint16
	Tutti       bool
	MaxInd      int
	MaxHS       int
	Pausa       time.Duration
	JARM        bool
	Revoca      bool
	SSLBL       bool
	ChiaveSSLBL string
	TimeoutHS   time.Duration
	Timeout     time.Duration
}

func leggiConfig(raw json.RawMessage) (config, error) {
	var cfg config
	err := enrich.LeggiConfig(raw, &cfg)
	return cfg, err
}
