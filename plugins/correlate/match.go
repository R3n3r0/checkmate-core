package main

import (
	"strings"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/findingkit"
)

// Vale dice se il finding soddisfa la condizione.
func (c Condizione) Vale(f plugincontract.Finding) bool {
	if !findingkit.GlobUno(c.Kind, f.Kind) || !findingkit.GlobUno(c.Key, f.Key) {
		return false
	}
	if len(c.Asset) > 0 && !findingkit.GlobUno(c.Asset, f.Asset) && !findingkit.GlobUno(c.Asset, findingkit.Host(f.Asset)) {
		return false
	}
	if len(c.Severity) > 0 {
		ok := false
		for _, s := range c.Severity {
			if g, _ := findingkit.Gravita(s); g == f.Severity {
				ok = true
			}
		}
		if !ok {
			return false
		}
	}
	if c.MinSeverity != "" {
		if g, _ := findingkit.Gravita(c.MinSeverity); f.Severity.Rank() < g.Rank() {
			return false
		}
	}
	if c.MaxSeverity != "" {
		if g, _ := findingkit.Gravita(c.MaxSeverity); f.Severity.Rank() > g.Rank() {
			return false
		}
	}
	if len(c.Port) > 0 {
		p, ok := findingkit.Porta(f), false
		for _, x := range c.Port {
			if x == p {
				ok = true
			}
		}
		if !ok {
			return false
		}
	}
	var ev any = map[string]any(f.Evidence)
	for _, cf := range c.evidenza {
		v, trovato := findingkit.Campo(ev, cf.percorso)
		if !cf.vale(v, trovato && v != nil) {
			return false
		}
	}
	return true
}

func (cf confronto) vale(v any, c bool) bool {
	switch cf.op {
	case "exists":
		return c == cf.valore.(bool)
	case "truthy":
		return findingkit.Vero(v) == cf.valore.(bool)
	case "eq":
		return c && uguale(v, cf.valore)
	case "ne":
		return !c || !uguale(v, cf.valore)
	case "glob":
		return c && findingkit.Glob(cf.valore.(string), findingkit.Testo(v))
	case "in":
		if !c {
			return false
		}
		for _, x := range cf.valore.([]any) {
			if uguale(v, x) {
				return true
			}
		}
		return false
	case "gt", "gte", "lt", "lte":
		n, ok := findingkit.Numero(v)
		if !c || !ok {
			return false
		}
		soglia, _ := findingkit.Numero(cf.valore)
		switch cf.op {
		case "gt":
			return n > soglia
		case "gte":
			return n >= soglia
		case "lt":
			return n < soglia
		default:
			return n <= soglia
		}
	}
	return false
}

// uguale confronta un'evidenza con un letterale della regola: true/false per
// verità (un oggetto KEV non vuoto vale true), numeri per valore, testi senza
// distinguere le maiuscole.
func uguale(v, lit any) bool {
	switch l := lit.(type) {
	case bool:
		return findingkit.Vero(v) == l
	case float64:
		n, ok := findingkit.Numero(v)
		return ok && n == l
	case string:
		return strings.EqualFold(findingkit.Testo(v), l)
	case nil:
		return v == nil
	}
	return findingkit.Testo(v) == findingkit.Testo(lit)
}
