package main

import (
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	"go-va-continous-scanner/plugins/netguard"
	"go-va-continous-scanner/plugins/xform"
)

func risolviHost(cfg config, dati map[string]any) (string, error) {
	if h := strings.TrimSpace(cfg.Host); h != "" {
		return h, nil
	}
	v, ok := xform.SoloValore(dati, "host")
	if !ok {
		return "", fmt.Errorf("host mancante: indicalo in configurazione o collega un nodo a monte")
	}
	if p := strings.TrimSpace(cfg.HostPath); p != "" {
		got, trovato := xform.Lookup(v, p)
		if !trovato {
			return "", fmt.Errorf("il campo %q non esiste nel dato in ingresso", p)
		}
		v = got
	}
	h := strings.TrimSpace(xform.ToString(v))
	if h == "" {
		return "", fmt.Errorf("host vuoto nel dato in ingresso")
	}
	return h, nil
}

// Bersaglio ricava host e porta da un host nudo, host:porta, [IPv6]:porta o
// una URL. Gli errori non riportano mai una URL.
func Bersaglio(grezzo string) (string, int, error) {
	grezzo = strings.TrimSpace(grezzo)
	if len(grezzo) > maxLunghezzaIngressoH {
		return "", 0, fmt.Errorf("host oltre %d caratteri", maxLunghezzaIngressoH)
	}
	host, portaStr := grezzo, ""
	if strings.Contains(grezzo, "://") {
		u, err := url.Parse(grezzo)
		if err != nil || u.Hostname() == "" {
			return "", 0, fmt.Errorf("URL non valida: %s", netguard.Oscura(grezzo))
		}
		host, portaStr = u.Hostname(), u.Port()
		if portaStr == "" && u.Scheme == "http" {
			return "", 0, fmt.Errorf("URL http: indica una porta TLS")
		}
	} else if h, p, err := net.SplitHostPort(grezzo); err == nil {
		host, portaStr = h, p
	} else {
		host = strings.TrimSuffix(strings.TrimPrefix(grezzo, "["), "]")
	}
	porta := 0
	if portaStr != "" {
		n, err := strconv.Atoi(portaStr)
		if err != nil || n < 1 || n > 65535 {
			return "", 0, fmt.Errorf("porta non valida nel bersaglio")
		}
		porta = n
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if _, err := netip.ParseAddr(host); err != nil && (len(host) > maxLunghezzaNome || !nomeValido.MatchString(host)) {
		return "", 0, fmt.Errorf("host non valido: ammessi hostname, IP o URL")
	}
	return host, porta, nil
}
