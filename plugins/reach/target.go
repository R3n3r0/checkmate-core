package main

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"

	"go-va-continous-scanner/plugins/netguard"
	"go-va-continous-scanner/plugins/xform"
)

// scomponi ricava host, schema e porta da cio' che l'utente ha scritto, che
// puo' essere un dominio nudo o una URL completa.
func scomponi(target string, portaCfg int) (host, schema string, porta int) {
	schema = "https"
	host = target
	if strings.Contains(target, "://") {
		if u, err := url.Parse(target); err == nil && u.Host != "" {
			schema = u.Scheme
			host = u.Hostname()
			if p := u.Port(); p != "" {
				if n, err := strconv.Atoi(p); err == nil {
					porta = n
				}
			}
		}
	}
	if h, p, err := net.SplitHostPort(host); err == nil {
		host = h
		if n, err := strconv.Atoi(p); err == nil && porta == 0 {
			porta = n
		}
	}
	if portaCfg > 0 {
		porta = portaCfg
	}
	if porta == 0 {
		if schema == "http" {
			porta = 80
		} else {
			porta = 443
		}
	}
	return host, schema, porta
}

func risolviTarget(cfg config, dati map[string]any) (string, error) {
	if t := strings.TrimSpace(cfg.Target); t != "" {
		return t, nil
	}
	v, ok := xform.SoloValore(dati, "target")
	if !ok {
		return "", fmt.Errorf("dominio mancante: indicalo in configurazione o collega un nodo a monte")
	}
	if p := strings.TrimSpace(cfg.TargetPath); p != "" {
		got, trovato := xform.Lookup(v, p)
		if !trovato {
			return "", fmt.Errorf("il campo %q non esiste nel dato in ingresso", p)
		}
		v = got
	}
	t := strings.TrimSpace(xform.ToString(v))
	if t == "" {
		return "", fmt.Errorf("dominio vuoto nel dato in ingresso")
	}
	return t, nil
}

// pulisci accorcia gli errori di rete, che altrimenti ripetono URL e indirizzo
// gia' presenti nel risultato.
func pulisci(err error) string {
	s := err.Error()
	// Un blocco di netguard si riporta dal motivo in poi: e' l'informazione
	// utile, e senza la URL che lo precede.
	if errors.Is(err, netguard.ErrBloccato) {
		if i := strings.Index(s, netguard.ErrBloccato.Error()); i >= 0 {
			return s[i:]
		}
	}
	if i := strings.LastIndex(s, ": "); i > 0 && len(s)-i < 60 {
		return s[i+2:]
	}
	return s
}
