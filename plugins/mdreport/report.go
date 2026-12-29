package main

import (
	"fmt"
	"sort"
	"strings"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/consegna"
)

var ordineGravita = []plugincontract.Severity{
	plugincontract.SeverityCritical, plugincontract.SeverityHigh, plugincontract.SeverityMedium,
	plugincontract.SeverityLow, plugincontract.SeverityInfo,
}

func contaGravita(voci []consegna.Voce, s plugincontract.Severity) int {
	n := 0
	for _, v := range voci {
		if v.Severity == s {
			n++
		}
	}
	return n
}

// gruppo sono i finding di un asset, gia' in ordine di gravita'.
type gruppo struct {
	asset string
	voci  []consegna.Voce
}

// raggruppa ordina gli asset per gravita' massima, poi per numero di
// finding, poi per nome.
func raggruppa(voci []consegna.Voce) []gruppo {
	indice := map[string]int{}
	var gruppi []gruppo
	for _, v := range voci {
		i, ok := indice[v.Asset]
		if !ok {
			i = len(gruppi)
			indice[v.Asset] = i
			gruppi = append(gruppi, gruppo{asset: v.Asset})
		}
		gruppi[i].voci = append(gruppi[i].voci, v)
	}
	sort.SliceStable(gruppi, func(i, j int) bool {
		a, b := gruppi[i], gruppi[j]
		ra, rb := a.voci[0].Severity.Rank(), b.voci[0].Severity.Rank()
		if ra != rb {
			return ra > rb
		}
		if len(a.voci) != len(b.voci) {
			return len(a.voci) > len(b.voci)
		}
		return a.asset < b.asset
	})
	return gruppi
}

func componi(cfg config, soglia plugincontract.Severity, voci []consegna.Voce) string {
	s := &scrittore{md: cfg.Formato == formatoMarkdown}
	s.titolo(1, s.t(cfg.Titolo))

	gruppi := raggruppa(voci)
	if len(voci) == 0 {
		s.riga(fmt.Sprintf("Nessun finding con gravità almeno %s.", soglia))
		return strings.TrimRight(s.b.String(), "\n") + "\n"
	}
	s.riga(fmt.Sprintf("%d finding su %d asset (gravità minima: %s).", len(voci), len(gruppi), soglia))
	s.riga("")

	// Riepilogo per gravita'.
	s.titolo(2, "Riepilogo")
	var righe [][]string
	for _, sev := range ordineGravita {
		if sev.Rank() < soglia.Rank() {
			continue
		}
		righe = append(righe, []string{etichettaGravita(sev), fmt.Sprint(contaGravita(voci, sev))})
	}
	righe = append(righe, []string{s.grassetto("Totale"), s.grassetto(fmt.Sprint(len(voci)))})
	s.tabella([]string{"Gravità", "Finding"}, map[int]bool{1: true}, righe)

	// I piu' gravi.
	if cfg.TopN > 0 {
		n := min(cfg.TopN, len(voci))
		if n == 1 {
			s.titolo(2, "Il più grave")
		} else {
			s.titolo(2, fmt.Sprintf("I %d più gravi", n))
		}
		righe = righe[:0]
		for i, v := range voci[:n] {
			righe = append(righe, []string{
				fmt.Sprint(i + 1),
				etichettaGravita(v.Severity),
				s.t(v.Asset),
				s.t(servizio(v)),
				s.t(consegna.Tronca(v.Title, maxTitoloInTabella)),
				s.t(v.Kind),
			})
		}
		s.tabella([]string{"#", "Gravità", "Asset", "Porta", "Titolo", "Kind"}, map[int]bool{0: true}, righe)
	}

	// Per asset.
	if cfg.PerAsset == nil || *cfg.PerAsset {
		s.titolo(2, "Per asset")
		for gi, g := range gruppi {
			if gi >= cfg.MaxAsset {
				s.riga(s.corsivo(fmt.Sprintf("… e altri %d asset non mostrati.", len(gruppi)-cfg.MaxAsset)))
				s.riga("")
				break
			}
			var parti []string
			for _, sev := range ordineGravita {
				if n := contaGravita(g.voci, sev); n > 0 {
					parti = append(parti, fmt.Sprintf("%d %s", n, sev))
				}
			}
			s.titolo(3, fmt.Sprintf("%s (%s)", s.t(g.asset), strings.Join(parti, ", ")))
			for vi, v := range g.voci {
				if vi >= cfg.MaxPerAsset {
					s.riga(s.corsivo(fmt.Sprintf("… e altri %d finding.", len(g.voci)-cfg.MaxPerAsset)))
					break
				}
				riga := fmt.Sprintf("- %s %s (%s: %s", s.grassetto(etichettaGravita(v.Severity)), s.t(v.Title), s.t(v.Kind), s.t(v.Key))
				if p := servizio(v); p != "" {
					riga += ", porta " + s.t(p)
				}
				riga += ")"
				s.riga(riga)
				if cfg.Dettaglio && strings.TrimSpace(v.Detail) != "" {
					s.riga("  " + s.t(consegna.Tronca(consegna.Pulisci(v.Detail), maxDettaglio)))
				}
			}
			s.riga("")
		}
	}
	return strings.TrimRight(s.b.String(), "\n") + "\n"
}
