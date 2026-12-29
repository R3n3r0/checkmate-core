package exposuregraph

// Classificazione degli indirizzi IP e delle zone di rete.

import "net/netip"

// cgnat è lo spazio condiviso dei carrier (RFC 6598): non è raggiungibile
// dall'internet, anche se netip non lo considera privato.
var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// ipPubblico dice se l'host è un indirizzo IP instradabile sull'internet.
// Un nome non conta: il nodo non risolve il DNS.
func ipPubblico(host string) bool {
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	ip = ip.Unmap()
	return ip.IsGlobalUnicast() && !ip.IsPrivate() && !cgnat.Contains(ip)
}

func dentro(z zona, ip netip.Addr) bool {
	ip = ip.Unmap()
	for _, p := range z.prefissi {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}
