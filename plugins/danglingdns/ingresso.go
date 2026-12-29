package main

import (
	"fmt"
	"net/netip"
	"net/url"
	"sort"
	"strings"

	"go-va-continous-scanner/plugins/xform"
)

// NormalizzaHost porta un nome in minuscolo senza punto finale e lo valida
// come hostname con almeno due etichette. Accetta anche una URL, da cui
// prende l'host. ok=false per un IP: un IP non ha NS ne' MX.
func NormalizzaHost(s string) (string, bool) {
	s = strings.TrimSpace(s)
	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		if err != nil {
			return "", false
		}
		s = u.Hostname()
	}
	s = strings.TrimPrefix(nomeDi(s), "*.")
	if s == "" || len(s) > 253 {
		return "", false
	}
	if _, err := netip.ParseAddr(s); err == nil {
		return "", false
	}
	parti := strings.Split(s, ".")
	if len(parti) < 2 {
		return "", false
	}
	for _, l := range parti {
		if !etichetta(l) {
			return "", false
		}
	}
	return s, true
}

// etichetta: lettere, cifre, trattini interni e underscore, al massimo 63.
func etichetta(l string) bool {
	if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
		return false
	}
	for _, c := range l {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

// raccogliNomi ritorna i nomi da controllare, senza doppioni e nell'ordine
// di arrivo. Un nome non valido in config e' un errore; nel dato in ingresso
// viene scartato con un avviso.
func raccogliNomi(cfg config, dati map[string]any) ([]string, []string, error) {
	var avvisi []string
	visti := map[string]bool{}
	var nomi []string
	aggiungi := func(n string) {
		if !visti[n] {
			visti[n] = true
			nomi = append(nomi, n)
		}
	}
	if len(cfg.Hosts) > 0 {
		for _, h := range cfg.Hosts {
			n, ok := NormalizzaHost(h)
			if !ok {
				return nil, nil, fmt.Errorf("nome %q non valido: serve un hostname, es. example.com", tronca(h, 80))
			}
			aggiungi(n)
		}
		return nomi, avvisi, nil
	}
	v, ok := xform.SoloValore(dati, "hosts")
	if !ok {
		return nil, nil, fmt.Errorf("nomi mancanti: indicali in configurazione o collega un nodo a monte")
	}
	if p := strings.TrimSpace(cfg.HostPath); p != "" {
		got, trovato := xform.Lookup(v, p)
		if !trovato {
			return nil, nil, fmt.Errorf("il campo %q non esiste nel dato in ingresso", p)
		}
		v = got
	}
	scartati := 0
	estrai(v, 0, func(g string) {
		if n, ok := NormalizzaHost(g); ok {
			aggiungi(n)
		} else {
			scartati++
		}
	})
	if scartati > 0 {
		avvisi = append(avvisi, fmt.Sprintf("%d valori in ingresso non sono hostname e sono stati ignorati", scartati))
	}
	if len(nomi) == 0 {
		return nil, nil, fmt.Errorf("nessun hostname valido nel dato in ingresso")
	}
	return nomi, avvisi, nil
}

// estrai passa a fn le stringhe di un valore: stringhe (anche con piu' valori
// separati da spazi, virgole o a capo), liste, oggetti con name/host/
// hostname/address/ip (le righe di subdomain-enum e cloud-inventory), finding
// subdomain (la key) e oggetti contenitore.
func estrai(v any, prof int, fn func(string)) {
	n := 0
	estraiN(v, prof, func(s string) {
		if n < maxValoriIngresso {
			n++
			fn(s)
		}
	})
}

func estraiN(v any, prof int, fn func(string)) {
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
			estraiN(el, prof+1, fn)
		}
	case []string:
		for _, el := range x {
			fn(el)
		}
	case map[string]any:
		if x["kind"] == "subdomain" {
			if k, ok := x["key"].(string); ok {
				fn(k)
				return
			}
		}
		for _, k := range []string{"name", "host", "hostname", "address", "ip", "prefix", "cidr"} {
			if s, ok := x[k].(string); ok {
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
			estraiN(x[k], prof+1, fn)
		}
	}
}

func tronca(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
