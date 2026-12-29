package enrich

import (
	"context"
	"errors"
	"go-va-continous-scanner/plugins/netguard"
	"net"
	"net/netip"
	"sort"
	"time"
)

// DNS

// Risolutore e' la parte di net.Resolver che serve ai plugin. I test lo
// sostituiscono con uno finto.
type Risolutore interface {
	LookupHost(ctx context.Context, host string) ([]string, error)
}

// RisolutoreNetguard e' il resolver puro di Go con le connessioni verso i
// server DNS che passano dal Dialer di netguard.
func RisolutoreNetguard(timeout time.Duration) Risolutore {
	d := netguard.Dialer(timeout)
	return &net.Resolver{PreferGo: true, Dial: d.DialContext}
}

// RisolviIP ritorna fino a max indirizzi del nome, ordinati. Un nome che non
// esiste (NXDOMAIN) non ha indirizzi e non e' un errore: il controllo e'
// stato fatto.
func RisolviIP(ctx context.Context, r Risolutore, nome string, timeout time.Duration, max int) ([]netip.Addr, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	ind, err := r.LookupHost(ctx, nome)
	if err != nil {
		var de *net.DNSError
		if errors.As(err, &de) && de.IsNotFound {
			return nil, nil
		}
		return nil, err
	}
	var out []netip.Addr
	visti := map[netip.Addr]bool{}
	for _, s := range ind {
		if ip, err := netip.ParseAddr(s); err == nil && ip.Zone() == "" && !visti[ip.Unmap()] {
			visti[ip.Unmap()] = true
			out = append(out, ip.Unmap())
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Less(out[j]) })
	if len(out) > max {
		out = out[:max]
	}
	return out, nil
}

var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// Pubblico dice se un indirizzo e' instradabile su Internet: le fonti di
// intel non sanno nulla degli indirizzi privati, e interrogarle per un 10.x
// rivela a terzi la rete interna.
func Pubblico(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || cgnat.Contains(ip) {
		return false
	}
	if !PermettiDocumentazione {
		for _, r := range nonInstradabili {
			if r.Contains(ip) {
				return false
			}
		}
	}
	return true
}

// PermettiDocumentazione fa trattare come pubblici gli indirizzi di
// documentazione. Esiste solo per i test, che li usano come IP finti verso
// server di prova; i plugin non lo impostano mai.
var PermettiDocumentazione bool

// nonInstradabili sono reti che IsGlobalUnicast considera globali ma che su
// Internet non esistono: documentazione (gli indirizzi degli esempi), test di
// prestazioni, riservate. Mandarle a una fonte esterna è inutile, e rivela
// la configurazione di chi le usa.
var nonInstradabili = []netip.Prefix{
	netip.MustParsePrefix("192.0.2.0/24"),    // TEST-NET-1
	netip.MustParsePrefix("198.51.100.0/24"), // TEST-NET-2
	netip.MustParsePrefix("203.0.113.0/24"),  // TEST-NET-3
	netip.MustParsePrefix("198.18.0.0/15"),   // benchmark
	netip.MustParsePrefix("240.0.0.0/4"),     // riservata
	netip.MustParsePrefix("2001:db8::/32"),   // documentazione IPv6
	netip.MustParsePrefix("3fff::/20"),       // documentazione IPv6 (RFC 9637)
}

// ErroreDNS riassume un errore di risoluzione senza dettagli superflui.
func ErroreDNS(err error) string {
	var de *net.DNSError
	if errors.As(err, &de) {
		switch {
		case de.IsTimeout:
			return "timeout DNS"
		case de.IsTemporary:
			return "errore DNS temporaneo"
		}
		return "errore DNS: " + tronca(de.Err, 80)
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "timeout DNS"
	}
	return tronca(err.Error(), 120)
}
