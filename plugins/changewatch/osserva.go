package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"regexp"
	"strings"

	"go-va-continous-scanner/plugins/netguard"
)

const (
	maxNomi = 10
	// maxLunghezzaURL limita la URL, e con lei la Key del finding.
	maxLunghezzaURL = 2048
	agente          = "checkmate-change-watch/0.1"
)

// resolvConf e' il file del resolver di sistema, sostituibile nei test.
var resolvConf = "/etc/resolv.conf"

var nomeValido = regexp.MustCompile(`^[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?)*$`)

// hostValido accetta un IP o un nome DNS.
func hostValido(h string) bool {
	if _, err := netip.ParseAddr(h); err == nil {
		return true
	}
	return h != "" && len(h) <= 253 && nomeValido.MatchString(h)
}

// nameserverDiSistema legge il primo nameserver di resolv.conf, come
// dns-mail. Ritorna "" se il file non c'e'.
func nameserverDiSistema(percorso string) string {
	f, err := os.Open(percorso)
	if err != nil {
		return ""
	}
	defer f.Close()
	sc := bufio.NewScanner(io.LimitReader(f, 64<<10))
	for sc.Scan() {
		campi := strings.Fields(sc.Text())
		if len(campi) < 2 || campi[0] != "nameserver" {
			continue
		}
		if ip, err := netip.ParseAddr(campi[1]); err == nil {
			return netip.AddrPortFrom(ip, 53).String()
		}
	}
	return ""
}

// ValidaResolver accetta "ip:porta" o "ip" (porta 53) e rifiuta cio' che
// netguard non lascerebbe raggiungere.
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

// pulisci riporta il motivo di un blocco di netguard senza cio' che lo
// precede, e toglie le URL dagli errori di net/http.
func pulisci(err error) string {
	err = netguard.SenzaURL(err)
	s := err.Error()
	if errors.Is(err, netguard.ErrBloccato) {
		if i := strings.Index(s, netguard.ErrBloccato.Error()); i >= 0 {
			return s[i:]
		}
	}
	return tronca(s, 200)
}
