package main

import (
	"strconv"
	"strings"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/findingkit"
)

// Correla applica le regole, nell'ordine, ai finding (senza i correlation).
func Correla(regole []Regola, fs []plugincontract.Finding) []Issue {
	fs = findingkit.SenzaKind(fs, findingkit.KindCorrelation)
	fs = append([]plugincontract.Finding(nil), fs...)
	findingkit.Ordina(fs)
	var out []Issue
	for i := range regole {
		r := &regole[i]
		chiavi, gruppi := raggruppa(r.Scope, fs)
		for _, k := range chiavi {
			if is, ok := valuta(r, gruppi[k]); ok {
				is.Gruppo = k
				switch r.Scope {
				case ambitoCVE, ambitoSegreto:
					is.Asset = k
				case ambitoPorta:
					// La chiave è "<host>/<porta>": l'host non contiene "/"
					// (Host toglie schema e path), un IPv6 sì ":".
					j := strings.LastIndex(k, "/")
					is.Asset = k[:j]
					is.Porta, _ = strconv.Atoi(k[j+1:])
				default:
					is.Asset = k
				}
				out = append(out, is)
			}
		}
	}
	return out
}

func valuta(r *Regola, gruppo []plugincontract.Finding) (Issue, bool) {
	membri := map[string]bool{}
	aggiungi := func(f plugincontract.Finding) { membri[f.Fingerprint()] = true }
	for _, c := range r.All {
		trovato := false
		for _, f := range gruppo {
			if c.Vale(f) {
				trovato = true
				aggiungi(f)
			}
		}
		if !trovato {
			return Issue{}, false
		}
	}
	if len(r.Any) > 0 {
		trovato := false
		for _, f := range gruppo {
			for _, c := range r.Any {
				if c.Vale(f) {
					trovato = true
					aggiungi(f)
					break
				}
			}
		}
		if !trovato {
			return Issue{}, false
		}
	}
	for _, c := range r.None {
		for _, f := range gruppo {
			if c.Vale(f) {
				return Issue{}, false
			}
		}
	}
	is := Issue{Regola: r, Base: plugincontract.SeverityInfo}
	kinds, hosts := map[string]bool{}, map[string]bool{}
	for _, f := range gruppo {
		if !membri[f.Fingerprint()] {
			continue
		}
		is.Membri = append(is.Membri, f)
		kinds[f.Kind] = true
		hosts[findingkit.Host(f.Asset)] = true
		is.Base = findingkit.Massima(is.Base, f.Severity)
	}
	minMembri := max(r.MinMembers, 1)
	if len(is.Membri) < minMembri || len(kinds) < r.MinKinds || len(hosts) < max(r.MinAssets, 1) {
		return Issue{}, false
	}
	g := is.Base
	if r.gravita != "" {
		g = findingkit.Massima(g, r.gravita)
	}
	is.Gravita = findingkit.PerRank(g.Rank() + r.Raise)
	return is, true
}
