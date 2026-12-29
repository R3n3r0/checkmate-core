package plugincontract

import (
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
)

// L'host di un asset è la macchina a cui appartiene: 127.0.0.1,
// http://127.0.0.1:18765 e http://127.0.0.1:18765/ sono tre asset ma un solo
// host. L'host lo usa per raggruppare i finding (services/findings) e per
// indicizzare i metadati degli asset (Input.AssetMeta); sta qui perché un
// plugin che legge Input.AssetMeta deve calcolarlo allo stesso modo.

// nonHostAssets sono gli asset che i plugin usano per indicare qualcosa che
// non è una macchina: compliance-map con ambito workflow riporta i controlli
// sull'asset "workflow".
var nonHostAssets = map[string]bool{"workflow": true}

// reAdvisoryID riconosce gli identificativi di vulnerabilità usati come asset
// (finding-correlate con ambito cve): CVE-2024-6387, GHSA-xxxx-xxxx-xxxx.
var reAdvisoryID = regexp.MustCompile(`(?i)^(cve-\d{4}-\d{4,}|ghsa(-[0-9a-z]{4}){3})$`)

// HostOf ricava l'host dall'asset di un finding. È una funzione pura:
//
//   - URL (con "://"): l'hostname, in minuscolo, senza porta, credenziali,
//     percorso né parentesi IPv6; http://[::1]:8080/x → ::1;
//   - host:porta e [ipv6]:porta: l'host;
//   - IP: la forma canonica di netip (2001:DB8::0:1 → 2001:db8::1, gli IPv4
//     mappati in IPv6 tornano IPv4);
//   - rete CIDR: la rete canonica (10.0.0.7/24 → 10.0.0.0/24);
//   - hostname o dominio, anche con un percorso (example.com/login): in
//     minuscolo, senza il punto finale;
//   - tutto il resto (vuoto, "workflow", CVE-…, testo con spazi o caratteri
//     che un hostname non ammette): stringa vuota, cioè nessun host.
func HostOf(asset string) string {
	a := strings.TrimSpace(asset)
	if a == "" {
		return ""
	}
	if strings.Contains(a, "://") {
		u, err := url.Parse(a)
		if err != nil {
			return ""
		}
		return hostPart(u.Hostname())
	}
	// Senza schema un percorso o una query dopo l'host non contano, a meno
	// che non sia una rete CIDR (10.0.0.0/24).
	if p, err := netip.ParsePrefix(a); err == nil {
		return p.Masked().String()
	}
	if i := strings.IndexAny(a, "/?#"); i >= 0 {
		a = a[:i]
	}
	if h, _, err := net.SplitHostPort(a); err == nil {
		return hostPart(h)
	}
	return hostPart(a)
}

// hostPart normalizza l'host già separato da schema, porta e percorso.
func hostPart(h string) string {
	h = strings.TrimSuffix(strings.TrimPrefix(h, "["), "]")
	if h == "" {
		return ""
	}
	if ip, err := netip.ParseAddr(h); err == nil {
		return ip.Unmap().String()
	}
	h = strings.TrimSuffix(strings.ToLower(h), ".")
	if nonHostAssets[h] || reAdvisoryID.MatchString(h) || !validHostname(h) {
		return ""
	}
	return h
}

// validHostname dice se h è un nome DNS plausibile: etichette di lettere,
// cifre, "-" e "_" (che i nomi di servizio usano), lunghe da 1 a 63
// byte, senza trattini agli estremi, al massimo 253 byte in tutto. I byte
// non ASCII passano: un nome internazionalizzato (bücher.example) resta com'è.
// Non serve un TLD: localhost e i nomi NetBIOS sono host.
func validHostname(h string) bool {
	if len(h) == 0 || len(h) > 253 {
		return false
	}
	for _, label := range strings.Split(h, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c >= 0x80) {
				return false
			}
		}
	}
	return true
}
