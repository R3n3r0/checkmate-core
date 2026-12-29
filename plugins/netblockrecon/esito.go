package main

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/cloudranges"
)

// prefisso e' un prefisso da cui si parte, con cio' che se ne sa.
type prefisso struct {
	Seme    string
	Pref    netip.Prefix
	Fonte   string // seed o announced
	ASN     []int64
	Holder  string
	RDAP    *bloccoRDAP
	Cloud   *cloudranges.Etichetta
	Enumera bool
	InUso   int
}

// indirizzo e' un IP enumerato e cio' che le sonde ne hanno ricavato.
type indirizzo struct {
	IP       netip.Addr
	Semi     []string
	Prefisso string
	PTR      []string
	PTRStato string // ok, nxdomain, servfail, refused, error
	TLS      *esitoTLS
	Cloud    *cloudranges.Etichetta
	errore   string
}

func (a *indirizzo) inUso() bool {
	return len(a.PTR) > 0 || (a.TLS != nil && a.TLS.Riuscito)
}

// enumerabile: IPv4 da /ptrMax in giu', IPv6 solo da /120.
func enumerabile(p netip.Prefix, ptrMax int) bool {
	if p.Addr().Is4() {
		return p.Bits() >= ptrMax
	}
	return p.Bits() >= bitsIPv6Enumerabili
}

func dimensione(p netip.Prefix) int {
	return 1 << (p.Addr().BitLen() - p.Bits())
}

func rigaPrefisso(p *prefisso) map[string]any {
	r := map[string]any{
		"seed": p.Seme, "prefix": p.Pref.String(), "source": p.Fonte, "asn": asnTesto(p.ASN),
		"holder": p.Holder, "enumerated": p.Enumera, "in_use": p.InUso,
		"rdap_name": "", "rdap_handle": "", "country": "", "org": "", "cloud": "",
	}
	if p.RDAP != nil {
		r["rdap_name"], r["rdap_handle"], r["country"], r["org"] = p.RDAP.Nome, p.RDAP.Handle, p.RDAP.Paese, p.RDAP.Org
		r["rdap_range"], r["rdap_server"] = p.RDAP.Intervallo, p.RDAP.Server
	}
	if p.Cloud != nil {
		r["cloud"] = p.Cloud.Provider
		r["cloud_detail"] = p.Cloud
	}
	return r
}

func findingDi(seme string, a *indirizzo) plugincontract.Finding {
	ev := map[string]any{"ip": a.IP.String(), "prefix": a.Prefisso, "ptr": nonNil(a.PTR), "ptr_status": a.PTRStato}
	var prove []string
	if len(a.PTR) > 0 {
		prove = append(prove, "PTR "+strings.Join(a.PTR, ", "))
	}
	if a.TLS != nil && a.TLS.Riuscito {
		ev["tls_port"], ev["tls_names"], ev["tls_issuer"] = a.TLS.Porta, nonNil(a.TLS.Nomi), a.TLS.Emittente
		prove = append(prove, fmt.Sprintf("TLS su %d", a.TLS.Porta))
	}
	if a.Cloud != nil {
		ev["cloud"] = a.Cloud
	}
	return plugincontract.Finding{
		Asset: seme, Kind: kindNetblock, Key: "ip/" + a.IP.String(), Severity: plugincontract.SeverityInfo,
		Title:      fmt.Sprintf("IP %s in uso nello spazio di %s", a.IP, seme),
		Detail:     "Indirizzo dello spazio IP del seme con segni di uso (" + strings.Join(prove, "; ") + "): verificare che sia un servizio noto e censito. I nomi possono essere di terzi: passarli a surface-scope prima di scansionarli.",
		Evidence:   ev,
		References: []string{"https://stat.ripe.net/" + a.IP.String()},
	}
}

func asnTesto(l []int64) string {
	var s []string
	for _, a := range l {
		s = append(s, "AS"+strconv.FormatInt(a, 10))
	}
	return strings.Join(s, " ")
}

func aggiungiUnico(l []string, s string) []string {
	for _, x := range l {
		if x == s {
			return l
		}
	}
	return append(l, s)
}

func nonNil(l []string) []string {
	if l == nil {
		return []string{}
	}
	return l
}
