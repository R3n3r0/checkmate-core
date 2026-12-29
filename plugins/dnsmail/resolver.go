package main

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"time"

	"go-va-continous-scanner/plugins/netguard"
)

// risolutoreRete interroga il DNS vero. TXT e MX passano da net.Resolver; CAA,
// che la standard library non conosce, con una query costruita a mano.
type risolutoreRete struct {
	r *net.Resolver
	// server e' l'ip:porta a cui mandare le query CAA. Vuoto se non lo si
	// conosce (resolver di sistema su una piattaforma senza resolv.conf).
	server string
	dial   func(ctx context.Context, network, address string) (net.Conn, error)
}

// nuovoRisolutoreRete costruisce il risolutore. Con un resolver esplicito
// tutte le connessioni passano da netguard, e net.Resolver usa il client DNS
// di Go invece di quello di sistema, cosi' che il Dial sia rispettato.
func nuovoRisolutoreRete(resolver string, timeout time.Duration) *risolutoreRete {
	if resolver == "" {
		d := &net.Dialer{Timeout: timeout}
		return &risolutoreRete{r: net.DefaultResolver, server: nameserverDiSistema("/etc/resolv.conf"), dial: d.DialContext}
	}
	d := netguard.Dialer(timeout)
	dial := func(ctx context.Context, network, _ string) (net.Conn, error) {
		// L'indirizzo proposto da net.Resolver (quello di resolv.conf) si
		// ignora: si parla solo con il resolver scelto.
		return d.DialContext(ctx, network, resolver)
	}
	return &risolutoreRete{
		r:      &net.Resolver{PreferGo: true, Dial: dial},
		server: resolver,
		dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return d.DialContext(ctx, network, resolver)
		},
	}
}

// I nomi si interrogano come assoluti (punto finale): niente domini di
// ricerca di resolv.conf, che trasformerebbero esempio.it in
// esempio.it.azienda.lan.
func assoluto(nome string) string { return strings.TrimSuffix(nome, ".") + "." }

func (r *risolutoreRete) LookupTXT(ctx context.Context, nome string) ([]string, error) {
	return r.r.LookupTXT(ctx, assoluto(nome))
}

func (r *risolutoreRete) LookupMX(ctx context.Context, nome string) ([]*net.MX, error) {
	return r.r.LookupMX(ctx, assoluto(nome))
}

func (r *risolutoreRete) LookupCAA(ctx context.Context, nome string) ([]RecordCAA, error) {
	if r.server == "" {
		return nil, errCAANonDisponibile
	}
	return queryCAA(ctx, r.dial, r.server, nome)
}

// nameserverDiSistema legge il primo nameserver di resolv.conf. Su Windows il
// file non c'e': si ritorna "" e la verifica CAA richiede un resolver esplicito.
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
