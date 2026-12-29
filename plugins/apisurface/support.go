package main

import (
	"errors"
	"net"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"go-va-continous-scanner/plugins/netguard"
)

func portaDi(u *url.URL) int {
	if p := u.Port(); p != "" {
		n, _ := strconv.Atoi(p)
		return n
	}
	if u.Scheme == "http" {
		return 80
	}
	return 443
}

func scrittura(metodo string) bool {
	switch metodo {
	case "POST", "PUT", "PATCH", "DELETE":
		return true
	}
	return false
}

func nomeFormato(f string) string {
	if f == "swagger" {
		return "Swagger"
	}
	return "OpenAPI"
}

func nomiSchemi(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// locale: loopback e localhost, che in una specifica di sviluppo sono
// normali in http.
func locale(h string) bool {
	if h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return true
	}
	ip, err := netip.ParseAddr(strings.Trim(h, "[]"))
	return err == nil && ip.IsLoopback()
}

// interno: indirizzi privati e nomi che non risolvono su Internet.
func interno(h string) bool {
	if ip, err := netip.ParseAddr(strings.Trim(h, "[]")); err == nil {
		return ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast()
	}
	for _, s := range []string{".local", ".internal", ".corp", ".lan", ".intranet", ".localdomain"} {
		if strings.HasSuffix(h, s) {
			return true
		}
	}
	return h == "localhost" || !strings.Contains(h, ".")
}

// pulisci toglie la URL dagli errori e accorcia i blocchi di netguard.
func pulisci(err error) string {
	err = netguard.SenzaURL(err)
	s := err.Error()
	if i := strings.Index(s, netguard.ErrBloccato.Error()); i >= 0 {
		return s[i:]
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return "timeout"
	}
	return tronca(s, 300)
}

func tronca(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
