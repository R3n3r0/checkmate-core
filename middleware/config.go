package middleware

import (
	"fmt"
	"net"
	"strings"

	"go-va-continous-scanner/helper"
)

// Config configura Guard.
type Config struct {
	// Token, se non vuoto, è richiesto come Bearer su /api/*.
	Token string
	// AdminToken, se non vuoto, è il solo token accettato sulle richieste per
	// cui Admin risponde true; sulle altre vale quanto Token.
	AdminToken string
	// Admin dice quali richieste sono riservate all'amministratore.
	Admin func(method, path string) bool
	// AllowedHosts sono i nomi accettati nell'header Host (senza porta).
	// "*" disattiva il controllo.
	AllowedHosts []string
	// MultipartPaths sono i percorsi che accettano un body multipart/form-data.
	MultipartPaths []string
	// Sessions, se non nil, riconosce le sessioni SSO (OIDC) dal cookie. Con
	// l'SSO configurato l'autenticazione è sempre richiesta.
	Sessions SessionResolver
	// APIKeys, se non nil, riconosce i token API creati dalla console.
	APIKeys APIKeyResolver
	// MetricsToken, se non vuoto, è un token che apre solo GET /metrics (vedi
	// MetricsAuth): su /api non vale nulla.
	MetricsToken string
	// Public dice quali richieste sotto /api/ non chiedono una credenziale
	// perché ne portano una propria nel body: oggi i link firmati delle
	// approvazioni (PublicAPI). Host, Origin, tipo del body e audit log
	// valgono anche per loro.
	Public func(method, path string) bool
}

// AuthRequired dice se /api/* richiede una credenziale: con API_TOKEN o con
// l'SSO configurati. Solo ADMIN_TOKEN, da solo, chiude le operazioni sui
// plugin e lascia aperto il resto.
func (cfg Config) AuthRequired() bool {
	return cfg.Token != "" || cfg.Sessions != nil
}

// LoopbackHosts sono i nomi accettati di default nell'header Host.
var LoopbackHosts = []string{"localhost", "127.0.0.1", "::1"}

// ParseHosts trasforma una lista separata da virgole in una slice; vuota se
// raw è vuoto.
func ParseHosts(raw string) []string {
	var out []string
	for _, h := range strings.Split(raw, ",") {
		if h = strings.TrimSpace(strings.ToLower(h)); h != "" {
			out = append(out, h)
		}
	}
	return out
}

// IsLoopback dice se l'indirizzo di bind (host senza porta) accetta solo
// connessioni locali.
func IsLoopback(bindHost string) bool {
	if bindHost == "localhost" {
		return true
	}
	ip := net.ParseIP(bindHost)
	return ip != nil && ip.IsLoopback()
}

// BindHost è l'interfaccia su cui ascolta il server: BIND_ADDR, di default
// solo loopback.
func BindHost() string {
	if h := helper.GetEnv("BIND_ADDR"); h != "" {
		return h
	}
	return "127.0.0.1"
}

// FromEnv costruisce la Config da API_TOKEN, ADMIN_TOKEN e ALLOWED_HOSTS. È fail-closed:
// un bind non loopback senza autenticazione (né token né SSO), o senza un
// elenco esplicito di host, esporrebbe l'API a chiunque e viene rifiutato.
// oidc dice se l'SSO è configurato; il resolver delle sessioni (Sessions) lo
// imposta poi chi avvia il servizio OIDC.
func FromEnv(bindHost string, oidc bool) (Config, error) {
	cfg := Config{
		Token:          helper.GetEnv("API_TOKEN"),
		AdminToken:     helper.GetEnv("ADMIN_TOKEN"),
		MetricsToken:   helper.GetEnv("METRICS_TOKEN"),
		Admin:          AdminOnly,
		Public:         PublicAPI,
		AllowedHosts:   ParseHosts(helper.GetEnv("ALLOWED_HOSTS")),
		MultipartPaths: []string{"/api/plugins/install"},
	}
	if cfg.AdminToken != "" && cfg.AdminToken == cfg.Token {
		return cfg, fmt.Errorf("ADMIN_TOKEN deve essere diverso da API_TOKEN")
	}
	// Il token delle metriche finisce nella config di Prometheus: se fosse
	// uguale a uno degli altri, chi legge quella config avrebbe l'API intera.
	if cfg.MetricsToken != "" && (cfg.MetricsToken == cfg.Token || cfg.MetricsToken == cfg.AdminToken) {
		return cfg, fmt.Errorf("METRICS_TOKEN deve essere diverso da API_TOKEN e ADMIN_TOKEN")
	}
	if IsLoopback(bindHost) {
		if len(cfg.AllowedHosts) == 0 {
			cfg.AllowedHosts = LoopbackHosts
		}
		return cfg, nil
	}
	if cfg.Token == "" && !oidc {
		return cfg, fmt.Errorf("BIND_ADDR=%s espone l'API fuori dalla macchina: imposta API_TOKEN o configura l'SSO (OIDC_ISSUER)", bindHost)
	}
	if len(cfg.AllowedHosts) == 0 {
		return cfg, fmt.Errorf("BIND_ADDR=%s: imposta ALLOWED_HOSTS con i nomi con cui si raggiunge il server", bindHost)
	}
	return cfg, nil
}
