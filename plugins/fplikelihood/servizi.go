package main

import (
	"encoding/json"
	"go-va-continous-scanner/plugins/findingkit"
	"strings"
)

// --- servizi --------------------------------------------------------------

type servizio struct {
	Porta    int
	Prodotto string
	// Testo e' versione, banner ed extra_info insieme: e' dove i pacchetti
	// delle distribuzioni scrivono la propria revisione.
	Testo string
}

// Servizi e' host → servizi.
type Servizi map[string][]servizio

const maxServizi = 50000

// LeggiServizi legge la porta services: le righe di nmap-scan (services, o
// il result con hosts e services) e di banner-grab, anche in liste di liste.
func LeggiServizi(v any) Servizi {
	out := Servizi{}
	if v == nil {
		return out
	}
	b, err := json.Marshal(v)
	if err != nil {
		return out
	}
	var generico any
	if json.Unmarshal(b, &generico) != nil {
		return out
	}
	n := 0
	var visita func(x any, host string, prof int)
	visita = func(x any, host string, prof int) {
		if prof > 5 || n >= maxServizi {
			return
		}
		switch t := x.(type) {
		case []any:
			for _, e := range t {
				visita(e, host, prof+1)
			}
		case map[string]any:
			h := host
			if a := testoCampo(t, "host", "asset", "ip", "address"); a != "" {
				h = a
			}
			for _, k := range []string{"services", "hosts", "result"} {
				if sub, ok := t[k]; ok {
					switch sub.(type) {
					case []any, map[string]any:
						visita(sub, h, prof+1)
						return
					}
				}
			}
			porta := 0
			if p, ok := findingkit.Numero(t["port"]); ok && p > 0 && p < 65536 {
				porta = int(p)
			}
			testo := strings.TrimSpace(strings.Join([]string{
				testoCampo(t, "version"), testoCampo(t, "banner"), testoCampo(t, "extra_info"),
			}, " "))
			h = findingkit.Host(h)
			if h == "" || porta == 0 || (testo == "" && testoCampo(t, "product") == "") {
				return
			}
			n++
			out[h] = append(out[h], servizio{Porta: porta, Prodotto: testoCampo(t, "product"), Testo: findingkit.Tronca(testo, 512)})
		}
	}
	visita(generico, "", 0)
	return out
}
