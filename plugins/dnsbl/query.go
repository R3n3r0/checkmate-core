package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"
	"time"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/enrich"
)

// NomeQuery costruisce il nome da risolvere per un IP: ottetti al contrario
// per IPv4, nibble al contrario per IPv6.
func NomeQuery(ip netip.Addr, zona string) string {
	ip = ip.Unmap()
	var b strings.Builder
	if ip.Is4() {
		a := ip.As4()
		fmt.Fprintf(&b, "%d.%d.%d.%d.", a[3], a[2], a[1], a[0])
	} else {
		a := ip.As16()
		const hex = "0123456789abcdef"
		for i := 15; i >= 0; i-- {
			b.WriteByte(hex[a[i]&0x0f])
			b.WriteByte('.')
			b.WriteByte(hex[a[i]>>4])
			b.WriteByte('.')
		}
	}
	b.WriteString(zona)
	return b.String()
}

// Esito di una query.
type Esito struct {
	Stato   string // listed, not-listed, refused, error
	Codici  []string
	Signif  []string
	Gravita plugincontract.Severity
	Errore  string
}

var (
	rete127   = netip.MustParsePrefix("127.0.0.0/8")
	errori127 = netip.MustParsePrefix("127.255.255.0/24")
)

// spamhaus dice se la zona e' di Spamhaus (anche il Data Query Service).
func spamhaus(zona string) bool {
	return strings.HasSuffix(zona, ".spamhaus.org") || strings.HasSuffix(zona, ".spamhaus.net")
}

// erroriSpamhaus sono i codici di errore documentati da Spamhaus.
var erroriSpamhaus = map[string]string{
	"127.255.255.252": "errore di digitazione nel nome della zona",
	"127.255.255.254": "query da un resolver pubblico o aperto: rifiutata",
	"127.255.255.255": "troppe query: limite superato",
	"127.0.1.255":     "la DBL non accetta query per indirizzi IP",
}

type significato struct {
	testo   string
	gravita plugincontract.Severity
}

// codiciZen: zen.spamhaus.org (SBL, CSS, XBL, DROP, PBL).
var codiciZen = map[string]significato{
	"127.0.0.2":  {"SBL: sorgente di spam verificata", plugincontract.SeverityHigh},
	"127.0.0.3":  {"SBL CSS: spam a basso volume (snowshoe)", plugincontract.SeverityMedium},
	"127.0.0.4":  {"XBL: host compromesso o infetto (exploit, botnet)", plugincontract.SeverityHigh},
	"127.0.0.5":  {"XBL: host compromesso o infetto", plugincontract.SeverityHigh},
	"127.0.0.6":  {"XBL: host compromesso o infetto", plugincontract.SeverityHigh},
	"127.0.0.7":  {"XBL: host compromesso o infetto", plugincontract.SeverityHigh},
	"127.0.0.9":  {"DROP: rete dirottata o controllata da criminali", plugincontract.SeverityHigh},
	"127.0.0.10": {"PBL (ISP): range di indirizzi per utenti finali, non per server di posta", plugincontract.SeverityMedium},
	"127.0.0.11": {"PBL (Spamhaus): range di indirizzi per utenti finali, non per server di posta", plugincontract.SeverityMedium},
}

// codiciDBL: dbl.spamhaus.org.
var codiciDBL = map[string]significato{
	"127.0.1.2":   {"DBL: dominio di spam", plugincontract.SeverityMedium},
	"127.0.1.4":   {"DBL: dominio di phishing", plugincontract.SeverityHigh},
	"127.0.1.5":   {"DBL: dominio di malware", plugincontract.SeverityHigh},
	"127.0.1.6":   {"DBL: dominio di C&C di botnet", plugincontract.SeverityHigh},
	"127.0.1.102": {"DBL: dominio legittimo abusato per spam", plugincontract.SeverityMedium},
	"127.0.1.103": {"DBL: dominio legittimo abusato come redirector", plugincontract.SeverityMedium},
	"127.0.1.104": {"DBL: dominio legittimo abusato per phishing", plugincontract.SeverityHigh},
	"127.0.1.105": {"DBL: dominio legittimo abusato per malware", plugincontract.SeverityHigh},
	"127.0.1.106": {"DBL: dominio legittimo abusato come C&C di botnet", plugincontract.SeverityHigh},
}

// Interpreta traduce gli indirizzi di risposta in un esito.
func Interpreta(zona string, indirizzi []string) Esito {
	e := Esito{Stato: "listed", Gravita: plugincontract.SeverityMedium}
	sort.Strings(indirizzi)
	var gravita plugincontract.Severity
	for _, s := range indirizzi {
		ip, err := netip.ParseAddr(s)
		if err != nil || !ip.Unmap().Is4() || !rete127.Contains(ip.Unmap()) {
			// Una risposta fuori da 127/8 non e' una risposta DNSBL: di
			// solito un resolver che riscrive NXDOMAIN verso una pagina.
			return Esito{Stato: "error", Errore: "risposta fuori da 127.0.0.0/8 (resolver che riscrive NXDOMAIN?)"}
		}
		ip = ip.Unmap()
		c := ip.String()
		if errori127.Contains(ip) || (spamhaus(zona) && c == "127.0.1.255") {
			m, ok := erroriSpamhaus[c]
			if !ok {
				m = "codice di errore della lista"
			}
			return Esito{Stato: "refused", Codici: []string{c}, Errore: m}
		}
		if c == "127.0.0.1" {
			return Esito{Stato: "error", Errore: "risposta 127.0.0.1: non e' un codice di elenco"}
		}
		e.Codici = append(e.Codici, c)
		var tab map[string]significato
		switch {
		case zona == "zen.spamhaus.org" || strings.HasSuffix(zona, ".zen.dq.spamhaus.net"):
			tab = codiciZen
		case zona == "dbl.spamhaus.org" || strings.HasSuffix(zona, ".dbl.dq.spamhaus.net"):
			tab = codiciDBL
		}
		sig, ok := tab[c]
		if !ok {
			sig = significato{"elencato (codice " + c + ")", plugincontract.SeverityMedium}
		}
		e.Signif = append(e.Signif, sig.testo)
		gravita = enrich.Max(gravita, sig.gravita)
	}
	if gravita != "" {
		e.Gravita = gravita
	}
	return e
}

// Interroga esegue una query DNSBL.
func Interroga(ctx context.Context, r Risolutore, nome, zona string, timeout time.Duration) Esito {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	ind, err := r.LookupHost(ctx, nome)
	if err != nil {
		var de *net.DNSError
		if errors.As(err, &de) && de.IsNotFound {
			return Esito{Stato: "not-listed"}
		}
		return Esito{Stato: "error", Errore: enrich.ErroreDNS(err)}
	}
	if len(ind) == 0 {
		return Esito{Stato: "not-listed"}
	}
	return Interpreta(zona, ind)
}
