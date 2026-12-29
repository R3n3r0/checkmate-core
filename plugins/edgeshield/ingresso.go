package main

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"

	"go-va-continous-scanner/plugins/netguard"
	"go-va-continous-scanner/plugins/xform"
)

// raccogli visita un dato in ingresso (stringhe, liste, oggetti, finding) e
// passa a f ogni stringa trovata, fino a maxValori.
func raccogli(v any, prof int, n *int, f func(string)) {
	if prof > maxProfondita || *n >= maxValori {
		return
	}
	switch x := v.(type) {
	case string:
		*n++
		f(x)
	case []any:
		for _, e := range x {
			raccogli(e, prof+1, n, f)
		}
	case []string:
		for _, e := range x {
			raccogli(e, prof+1, n, f)
		}
	case map[string]any:
		// Un finding subdomain: il nome e' nella Key.
		if k, _ := x["kind"].(string); k == "subdomain" {
			raccogli(x["key"], prof+1, n, f)
			return
		}
		chiavi := make([]string, 0, len(x))
		for k := range x {
			chiavi = append(chiavi, k)
		}
		sort.Strings(chiavi)
		for _, k := range chiavi {
			raccogli(x[k], prof+1, n, f)
		}
	}
}

// leggiNomi legge i nomi dalla config o dalla porta hosts.
func leggiNomi(cfg config, dati map[string]any, max int) ([]string, int, error) {
	var grezzi []string
	if len(cfg.Hosts) > 0 {
		grezzi = cfg.Hosts
	} else {
		v, ok := dati["hosts"]
		if !ok || v == nil {
			return nil, 0, fmt.Errorf("nomi mancanti: indicali in hosts o collega un nodo a monte alla porta hosts")
		}
		if p := strings.TrimSpace(cfg.HostPath); p != "" {
			if l, ok := v.([]any); ok {
				var sel []any
				for _, e := range l {
					if got, ok := xform.Lookup(e, p); ok {
						sel = append(sel, got)
					}
				}
				v = sel
			} else if got, ok := xform.Lookup(v, p); ok {
				v = got
			} else {
				return nil, 0, fmt.Errorf("il campo %q non esiste nel dato in ingresso", p)
			}
		}
		n := 0
		raccogli(v, 0, &n, func(s string) { grezzi = append(grezzi, s) })
	}
	visti := map[string]bool{}
	var out []string
	oltre := 0
	for _, g := range grezzi {
		nome, ok := nomeDa(g)
		if !ok || visti[nome] {
			continue
		}
		visti[nome] = true
		if len(out) >= max {
			oltre++
			continue
		}
		out = append(out, nome)
	}
	if len(out) == 0 {
		return nil, 0, fmt.Errorf("nessun nome valido in ingresso")
	}
	return out, oltre, nil
}

// leggiOrigini raccoglie gli IP candidati dalla config e dalla porta
// origins. Quelli che netguard non ammette si scartano con un avviso.
func leggiOrigini(cfg config, dati map[string]any, max int) ([]netip.Addr, []string, int) {
	var grezzi []string
	grezzi = append(grezzi, cfg.Origins...)
	if v, ok := dati["origins"]; ok && v != nil {
		n := 0
		raccogli(v, 0, &n, func(s string) { grezzi = append(grezzi, s) })
	}
	visti := map[netip.Addr]bool{}
	var out []netip.Addr
	var avvisi []string
	oltre := 0
	for _, g := range grezzi {
		ip, err := netip.ParseAddr(strings.Trim(strings.TrimSpace(g), "[]"))
		if err != nil || ip.Zone() != "" {
			continue
		}
		ip = ip.Unmap()
		if visti[ip] {
			continue
		}
		visti[ip] = true
		if err := netguard.Verifica(ip); err != nil {
			avvisi = append(avvisi, fmt.Sprintf("origine %s scartata: %s", ip, pulisci(err)))
			continue
		}
		if len(out) >= max {
			oltre++
			continue
		}
		out = append(out, ip)
	}
	return out, avvisi, oltre
}
