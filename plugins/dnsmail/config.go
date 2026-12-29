package main

import (
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"time"

	"go-va-continous-scanner/plugins/netguard"
	"go-va-continous-scanner/plugins/xform"
)

type config struct {
	// Dominio da verificare. Accetta anche una URL o un indirizzo email, da cui
	// si prende il dominio. Vuoto = preso dal dato in ingresso.
	Dominio string `json:"domain"`
	// DominioPath estrae il dominio da un oggetto in ingresso.
	DominioPath string `json:"domain_path"`
	// Resolver "ip:porta" (o solo ip, porta 53). Vuoto = resolver di sistema.
	Resolver string `json:"resolver"`
	// TimeoutMs dell'intera verifica. Default 10000.
	TimeoutMs int `json:"timeout_ms"`
}

const (
	timeoutDefault   = 10 * time.Second
	maxTimeoutMs     = 120000
	maxLunghezzaNome = 253
	// maxLookupSPF e' il limite di RFC 7208, 4.6.4.
	maxLookupSPF = 10
	// maxQuerySPF limita le query fatte per contare i lookup: una catena di
	// include ostile non deve far interrogare il DNS all'infinito.
	maxQuerySPF = 20
	// maxValore e' la lunghezza massima di un record riportato nell'evidenza.
	maxValore = 1024
)

const kindDNSMail = "dns-mail"

// validaConfig controlla i limiti della config e ritorna il resolver in forma
// ip:porta ("" = quello di sistema).
func validaConfig(cfg config) (string, error) {
	if cfg.TimeoutMs < 0 || cfg.TimeoutMs > maxTimeoutMs {
		return "", fmt.Errorf("timeout_ms %d fuori scala (0-%d)", cfg.TimeoutMs, maxTimeoutMs)
	}
	return ValidaResolver(cfg.Resolver)
}

// ValidaResolver accetta "ip:porta" o "ip" (porta 53) e rifiuta cio' che
// netguard non lascerebbe raggiungere, con un errore leggibile invece del
// fallimento di ogni singola query.
func ValidaResolver(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", nil
	}
	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		ip, err2 := netip.ParseAddr(strings.Trim(s, "[]"))
		if err2 != nil {
			return "", fmt.Errorf("resolver non valido: %q — atteso ip:porta, es. 1.1.1.1:53", tronca(s, 60))
		}
		ap = netip.AddrPortFrom(ip, 53)
	}
	if ap.Port() == 0 {
		return "", fmt.Errorf("resolver non valido: porta 0")
	}
	if err := netguard.Verifica(ap.Addr()); err != nil {
		return "", fmt.Errorf("resolver non ammesso: %w", err)
	}
	return ap.String(), nil
}

func risolviDominio(cfg config, dati map[string]any) (string, error) {
	if d := strings.TrimSpace(cfg.Dominio); d != "" {
		return d, nil
	}
	v, ok := xform.SoloValore(dati, "domain")
	if !ok {
		return "", fmt.Errorf("dominio mancante: indicalo in configurazione o collega un nodo a monte")
	}
	if p := strings.TrimSpace(cfg.DominioPath); p != "" {
		got, trovato := xform.Lookup(v, p)
		if !trovato {
			return "", fmt.Errorf("il campo %q non esiste nel dato in ingresso", p)
		}
		v = got
	}
	d := strings.TrimSpace(xform.ToString(v))
	if d == "" {
		return "", fmt.Errorf("dominio vuoto nel dato in ingresso")
	}
	return d, nil
}

var nomeValido = regexp.MustCompile(`^[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?)+$`)

// NormalizzaDominio ricava il dominio da un dominio nudo, una URL o un
// indirizzo email, in minuscolo e senza punto finale. Gli errori non riportano
// la URL: puo' contenere credenziali.
func NormalizzaDominio(s string) (string, error) {
	s = strings.TrimSpace(s)
	switch {
	case strings.Contains(s, "://"):
		u, err := url.Parse(s)
		if err != nil || u.Hostname() == "" {
			return "", fmt.Errorf("URL non valida: %s", netguard.Oscura(s))
		}
		s = u.Hostname()
	case strings.Contains(s, "@"):
		s = s[strings.LastIndex(s, "@")+1:]
	}
	d := strings.TrimSuffix(strings.ToLower(s), ".")
	if len(d) > maxLunghezzaNome || !nomeValido.MatchString(d) {
		return "", fmt.Errorf("dominio non valido: %q — atteso un nome come esempio.it", tronca(d, 80))
	}
	if _, err := netip.ParseAddr(d); err == nil {
		return "", fmt.Errorf("dominio non valido: %q e' un indirizzo IP", d)
	}
	return d, nil
}
