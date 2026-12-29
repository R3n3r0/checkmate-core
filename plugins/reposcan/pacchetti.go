package main

import (
	"fmt"
	"sort"
	"strings"
	"unicode"

	"go-va-continous-scanner/plugins/findingkit"
	"go-va-continous-scanner/plugins/lockfilekit"
)

const (
	maxNome     = 300
	maxVersione = 120
)

// inventario legge i lockfile di HEAD con il parser di lockfile-inventory e
// ritorna l'uscita packages nella stessa forma, per osv-lookup. Un lockfile
// che non si interpreta e' un avviso; oltre max_packages l'uscita non viene
// emessa: un inventario troncato farebbe risolvere a osv-lookup le
// vulnerabilita' dei pacchetti tagliati.
func inventario(m *Materializzato, imp impostazioni, asset string) (map[string]any, int, []string, error) {
	var avvisi []string
	visti := map[string]int{}
	var elenco []map[string]any
	file := make([]map[string]any, 0, len(m.Lockfile))
	sviluppo, irrisolte := 0, 0
	lock := append([]Lockfile(nil), m.Lockfile...)
	sort.Slice(lock, func(i, j int) bool { return lock[i].Percorso < lock[j].Percorso })
	for _, l := range lock {
		dip, err := lockfilekit.Interpreta(l.Formato, l.Dati)
		if err != nil {
			avvisi = append(avvisi, fmt.Sprintf("lockfile %s non interpretato: %s", findingkit.Tronca(l.Percorso, 120), findingkit.Tronca(err.Error(), 160)))
			continue
		}
		eco := lockfilekit.EcosistemaFormato[l.Formato]
		sort.SliceStable(dip, func(i, j int) bool {
			if dip[i].Nome != dip[j].Nome {
				return dip[i].Nome < dip[j].Nome
			}
			return dip[i].Versione < dip[j].Versione
		})
		letti := 0
		for _, d := range dip {
			if d.Dev && !imp.IncludiDev {
				sviluppo++
				continue
			}
			nome, ver := strings.TrimSpace(d.Nome), strings.TrimSpace(d.Versione)
			if eco == "Go" {
				// Il database Go di OSV ha le versioni senza la "v".
				ver = strings.TrimPrefix(ver, "v")
			}
			if d.NonRisolta != "" || nome == "" || ver == "" || len(nome) > maxNome || len(ver) > maxVersione ||
				strings.ContainsFunc(nome, unicode.IsControl) || strings.ContainsFunc(ver, unicode.IsControl) {
				irrisolte++
				continue
			}
			k := eco + "\x00" + nome + "\x00" + ver
			if i, ok := visti[k]; ok {
				// Lo stesso pacchetto in due file: basta che uno lo usi a runtime.
				if !d.Dev {
					delete(elenco[i], "dev")
				}
				continue
			}
			if len(elenco) >= imp.MaxPacchetti {
				avvisi = append(avvisi, fmt.Sprintf("piu' di %d pacchetti: uscita packages non emessa, alza max_packages (al massimo %d)", imp.MaxPacchetti, pacchMassimo))
				return nil, 0, avvisi, nil
			}
			visti[k] = len(elenco)
			r := map[string]any{"asset": asset, "name": nome, "version": ver, "ecosystem": eco,
				"purl": lockfilekit.Purl(eco, nome, ver), "file": l.Percorso, "origin": origineRepo}
			if d.Dev {
				r["dev"] = true
			}
			elenco = append(elenco, r)
			letti++
		}
		file = append(file, map[string]any{"file": l.Percorso, "format": l.Formato, "ecosystem": eco, "packages": letti, "entries": len(dip)})
	}
	if len(m.Lockfile) == 0 {
		avvisi = append(avvisi, "nessun lockfile riconosciuto in HEAD: l'uscita packages e' vuota")
	}
	if irrisolte > 0 {
		avvisi = append(avvisi, fmt.Sprintf("%d dipendenze senza una versione risolta (proprieta' del pom, intervalli, riferimenti git) non vanno a osv-lookup", irrisolte))
	}
	pacch := make([]any, 0, len(elenco))
	for _, r := range elenco {
		pacch = append(pacch, r)
	}
	pk := map[string]any{"source": "repo-scan", "asset": asset, "packages": pacch, "files": file, "dev_skipped": sviluppo}
	return pk, len(elenco), avvisi, nil
}
