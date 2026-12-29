package policy

import (
	"net"
	"net/netip"
	"regexp"
	"strings"
)

// nomeDNS ammette un hostname (anche con underscore, che si trova nei nomi
// interni) e nient'altro.
var nomeDNS = regexp.MustCompile(`^[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?)*$`)

// NomeDNS dice se s, già in minuscolo, ha la forma di un hostname. La
// lunghezza non si controlla.
func NomeDNS(s string) bool { return nomeDNS.MatchString(s) }

// IndirizzoVietato sono gli indirizzi che non hanno senso come bersaglio e
// che un perimetro non può contenere: link-local (dove stanno i metadata
// cloud), non specificato, multicast.
func IndirizzoVietato(a netip.Addr) bool {
	a = a.Unmap()
	return a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() || a.IsUnspecified() || a.IsMulticast() || a.IsInterfaceLocalMulticast()
}

// retiVietate sono le reti con indirizzi vietati.
var retiVietate = []netip.Prefix{
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("0.0.0.0/32"),
	netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("ff00::/8"),
}

// ReteVietata dice se la rete contiene indirizzi vietati.
func ReteVietata(p netip.Prefix) bool {
	for _, v := range retiVietate {
		if p.Overlaps(v) {
			return true
		}
	}
	return false
}

// NormalizzaHost riduce host (anche "host:porta", "[::1]:443" o una URL) al
// nome in minuscolo, senza punto finale ne' porta.
func NormalizzaHost(host string) string {
	h := strings.TrimSpace(host)
	if i := strings.Index(h, "://"); i >= 0 {
		h = h[i+3:]
		if j := strings.IndexAny(h, "/?#"); j >= 0 {
			h = h[:j]
		}
		if j := strings.LastIndex(h, "@"); j >= 0 {
			h = h[j+1:]
		}
	}
	if sh, _, err := net.SplitHostPort(h); err == nil {
		h = sh
	}
	h = strings.TrimSuffix(strings.TrimPrefix(h, "["), "]")
	return strings.ToLower(strings.TrimSuffix(h, "."))
}
