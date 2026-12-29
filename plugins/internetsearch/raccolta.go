package main

import (
	"net/netip"
	"sort"
	"strings"

	"go-va-continous-scanner/plugins/enrich"
)

// raccolta tiene i bersagli distinti, nell'ordine in cui arrivano, e le
// righe per la tabella della console.
type raccolta struct {
	max      int
	nomi     bool
	ips      map[netip.Addr]bool
	domini   map[string]bool
	righe    []map[string]any
	pieno    bool
	scartati int
}

func nuovaRaccolta(max int, nomi bool) *raccolta {
	return &raccolta{max: max, nomi: nomi, ips: map[netip.Addr]bool{}, domini: map[string]bool{}}
}

func (r *raccolta) totale() int { return len(r.ips) + len(r.domini) }

// host aggiunge un risultato: l'IP (puo' mancare per una web property di
// Censys) e i nomi. Falso quando la raccolta e' piena.
func (r *raccolta) host(query, ip string, nomi []string, porta int, trasporto, org, prodotto, quando string) bool {
	var nomiValidi []string
	aggiungi := func(f func()) bool {
		if r.totale() >= r.max {
			r.pieno = true
			return false
		}
		f()
		return true
	}
	if ip = strings.TrimSpace(ip); ip != "" {
		a, err := netip.ParseAddr(ip)
		switch {
		case err != nil || a.Zone() != "":
			r.scartati++
			ip = ""
		case !enrich.Pubblico(a.Unmap()):
			// I motori indicizzano solo Internet: un indirizzo privato in
			// una risposta e' un errore del dato, non un bersaglio.
			r.scartati++
			ip = ""
		default:
			a = a.Unmap()
			ip = a.String()
			if !r.ips[a] && !aggiungi(func() { r.ips[a] = true }) {
				return false
			}
		}
	}
	for _, n := range nomi {
		if len(nomiValidi) >= maxNomiPerHost {
			break
		}
		d, ok := enrich.ValidaDominio(strings.TrimPrefix(strings.TrimSpace(n), "*."))
		if !ok {
			if strings.TrimSpace(n) != "" {
				r.scartati++
			}
			continue
		}
		nomiValidi = append(nomiValidi, d)
		if r.nomi && !r.domini[d] && !aggiungi(func() { r.domini[d] = true }) {
			return false
		}
	}
	if ip == "" && (len(nomiValidi) == 0 || !r.nomi) {
		return true
	}
	if len(r.righe) < maxRighe {
		riga := map[string]any{
			"query": enrich.Tronca(query, 80), "ip": ip, "hostnames": strings.Join(nomiValidi, ", "),
			"org": enrich.Tronca(org, maxLungCampo), "product": enrich.Tronca(prodotto, maxLungCampo),
			"transport": trasporto, "last_seen": enrich.Tronca(quando, 40),
		}
		if porta > 0 && porta <= 65535 {
			riga["port"] = porta
		}
		r.righe = append(r.righe, riga)
	}
	return true
}

// lista: i nomi in ordine alfabetico, poi gli IP in ordine di indirizzo.
func (r *raccolta) lista() []any {
	nomi := make([]string, 0, len(r.domini))
	for d := range r.domini {
		nomi = append(nomi, d)
	}
	sort.Strings(nomi)
	ips := make([]netip.Addr, 0, len(r.ips))
	for a := range r.ips {
		ips = append(ips, a)
	}
	sort.Slice(ips, func(i, j int) bool { return ips[i].Less(ips[j]) })
	out := make([]any, 0, len(nomi)+len(ips))
	for _, d := range nomi {
		out = append(out, d)
	}
	for _, a := range ips {
		out = append(out, a.String())
	}
	return out
}
