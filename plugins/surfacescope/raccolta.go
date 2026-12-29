package main

import (
	"encoding/json"
	"sort"
	"strings"
)

// raccolta e' lo stato della lettura delle porte di discovery.
type raccolta struct {
	voci     map[string]*voce
	ordine   []string
	letti    int
	scartati int
	reti     int
	troncato bool
}

func (r *raccolta) aggiungi(c candidato, sorgente string) {
	k := c.Tipo + "\x00" + c.Valore
	v, ok := r.voci[k]
	if !ok {
		if len(r.voci) >= maxCandidati {
			r.troncato = true
			return
		}
		v = &voce{candidato: c, Sorgenti: map[string]bool{}}
		r.voci[k] = v
		r.ordine = append(r.ordine, k)
	}
	v.Sorgenti[sorgente] = true
}

// valore registra un valore grezzo: una URL porta con se' anche il suo host.
func (r *raccolta) valore(s, sorgente string) {
	if r.letti >= maxCandidati {
		r.troncato = true
		return
	}
	r.letti++
	c, rete, ok := classifica(s)
	switch {
	case rete:
		r.reti++
		return
	case !ok:
		r.scartati++
		return
	}
	r.aggiungi(c, sorgente)
	if c.Tipo == tipoURL {
		h := candidato{Tipo: tipoNome, Valore: c.Host, Host: c.Host}
		if c.IP.IsValid() {
			h = candidatoIP(c.IP)
		}
		r.aggiungi(h, sorgente)
	}
}

// campiIdentita sono i campi da cui si legge l'asset di un oggetto, in
// ordine: il primo presente vince.
var campiIdentita = []string{"url", "host", "hostname", "fqdn", "name", "domain", "address", "ip", "asset"}

// estrai visita un valore in ingresso e passa a fn ogni stringa candidata:
// stringhe (anche con piu' valori separati da spazi, virgole o a capo),
// liste (anche di liste, da collect), oggetti con un campo d'identita'
// (righe di subdomain-enum e cloud-inventory), finding (l'asset, e per i
// finding subdomain la key, che e' il sottodominio) e oggetti contenitore
// (merge, uscite intere), visitati per chiave in ordine alfabetico.
func estrai(v any, prof int, fn func(string)) {
	if prof > maxProfondita {
		return
	}
	switch x := v.(type) {
	case string:
		for _, p := range strings.FieldsFunc(x, func(r rune) bool {
			return r == ',' || r == ';' || r == ' ' || r == '\n' || r == '\t' || r == '\r'
		}) {
			fn(p)
		}
	case []any:
		for _, el := range x {
			estrai(el, prof+1, fn)
		}
	case map[string]any:
		if a, ok := x["asset"].(string); ok {
			if _, ok := x["kind"].(string); ok {
				if k, ok := x["key"].(string); ok {
					fn(a)
					if x["kind"] == "subdomain" {
						fn(k)
					}
					return
				}
			}
		}
		for _, c := range campiIdentita {
			if s, ok := x[c].(string); ok && strings.TrimSpace(s) != "" {
				fn(s)
				return
			}
		}
		chiavi := make([]string, 0, len(x))
		for k := range x {
			chiavi = append(chiavi, k)
		}
		sort.Strings(chiavi)
		for _, k := range chiavi {
			estrai(x[k], prof+1, fn)
		}
	default:
		// Nel runtime .so possono arrivare slice tipizzate: un giro per JSON
		// le riporta alle forme generiche.
		if v == nil {
			return
		}
		b, err := json.Marshal(v)
		if err != nil {
			return
		}
		var g any
		if json.Unmarshal(b, &g) == nil {
			switch g.(type) {
			case []any, map[string]any:
				estrai(g, prof+1, fn)
			}
		}
	}
}
