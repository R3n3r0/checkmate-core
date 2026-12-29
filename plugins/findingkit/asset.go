package findingkit

import (
	"go-va-continous-scanner/plugincontract"
	"net"
	"net/url"
	"strconv"
	"strings"
)

// --- asset e porte --------------------------------------------------------

// Host riduce un asset al nome dell'host, in minuscolo: "https://Shop.example.com:8443"
// diventa "shop.example.com", "[::1]" diventa "::1". Serve a ritrovare sotto
// lo stesso asset i finding di plugin che usano forme diverse (l'host per
// port-scan, l'origine per http-headers).
func Host(asset string) string {
	a := strings.TrimSpace(asset)
	if strings.Contains(a, "://") {
		if u, err := url.Parse(a); err == nil && u.Hostname() != "" {
			return strings.ToLower(u.Hostname())
		}
	}
	if h, _, err := net.SplitHostPort(a); err == nil && h != "" {
		return strings.ToLower(h)
	}
	return strings.ToLower(strings.Trim(a, "[]"))
}

// Porta ritorna la porta del finding: Port se c'è, altrimenti quella della URL
// dell'asset (esplicita, o 443/80 dallo schema). 0 se non si ricava.
func Porta(f plugincontract.Finding) int {
	if f.Port > 0 {
		return f.Port
	}
	if !strings.Contains(f.Asset, "://") {
		return 0
	}
	u, err := url.Parse(strings.TrimSpace(f.Asset))
	if err != nil {
		return 0
	}
	if p, err := strconv.Atoi(u.Port()); err == nil && p > 0 && p < 65536 {
		return p
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return 443
	case "http":
		return 80
	}
	return 0
}
