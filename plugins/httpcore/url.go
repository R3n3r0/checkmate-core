package httpcore

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"

	"go-va-continous-scanner/plugins/netguard"
)

const maxLunghezzaURLDefault = 4096

// NormalizzaURL valida la URL grezza e la riduce a una forma canonica: schema
// di default https, solo http/https ammessi, host in minuscolo, lunghezza
// limitata a maxLen (0 = default). Gli errori citano al massimo schema e host.
func NormalizzaURL(raw string, maxLen int) (string, error) {
	raw = strings.TrimSpace(raw)
	if maxLen <= 0 {
		maxLen = maxLunghezzaURLDefault
	}
	if len(raw) > maxLen {
		return "", fmt.Errorf("URL oltre %d caratteri", maxLen)
	}
	if raw == "" {
		return "", errors.New("URL vuota")
	}
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("URL non valida: %s", Oscura(raw))
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", fmt.Errorf("schema %q non ammesso: solo http e https", u.Scheme)
	}
	if u.Hostname() == "" {
		return "", fmt.Errorf("URL senza host: %s", Oscura(raw))
	}
	u.Host = strings.ToLower(u.Host)
	if u.Path == "" {
		u.Path = "/"
	}
	return u.String(), nil
}

// Pulisci toglie la URL dagli errori di net/http (path e query contengono
// spesso un token), accorcia i blocchi di netguard e normalizza i timeout.
func Pulisci(err error) string {
	if err == nil {
		return ""
	}
	err = netguard.SenzaURL(err)
	s := err.Error()
	if errors.Is(err, netguard.ErrBloccato) {
		if i := strings.Index(s, netguard.ErrBloccato.Error()); i >= 0 {
			return tronca(s[i:], 300)
		}
	}
	if errors.Is(err, context.DeadlineExceeded) ||
		strings.Contains(s, "deadline exceeded") ||
		strings.Contains(s, "Client.Timeout") {
		return "tempo scaduto"
	}
	return tronca(s, 300)
}

// Oscura riduce una URL a schema e host (ri-export di netguard.Oscura).
func Oscura(u string) string { return netguard.Oscura(u) }

func tronca(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

// hostDi estrae l'host (minuscolo) da una URL, per il rate-limit per-host.
func hostDi(rawURL string) string {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return rawURL
	}
	return strings.ToLower(u.Hostname())
}
