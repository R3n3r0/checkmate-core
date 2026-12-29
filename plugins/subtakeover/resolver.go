package main

import (
	"bufio"
	"fmt"
	"io"
	"net/netip"
	"os"
	"strings"
)

// nameserverDiSistema legge il primo nameserver di resolv.conf. Su Windows il
// file non c'e': si ritorna "" e serve un resolver esplicito.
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
			return netip.AddrPortFrom(ip.WithZone(""), 53).String()
		}
	}
	return ""
}

// ValidaResolver accetta un IP, con porta facoltativa (default 53). Niente
// nomi: risolvere il resolver richiederebbe un altro resolver.
func ValidaResolver(s string) (string, error) {
	s = strings.TrimSpace(s)
	if ap, err := netip.ParseAddrPort(s); err == nil {
		if ap.Port() == 0 {
			return "", fmt.Errorf("resolver %q: porta 0 non valida", s)
		}
		return ap.String(), nil
	}
	if ip, err := netip.ParseAddr(strings.Trim(s, "[]")); err == nil && ip.Zone() == "" {
		return netip.AddrPortFrom(ip, 53).String(), nil
	}
	return "", fmt.Errorf("resolver %q non valido: serve un indirizzo IP, con porta facoltativa (es. 1.1.1.1 o 9.9.9.9:53)", tronca(s, 80))
}
