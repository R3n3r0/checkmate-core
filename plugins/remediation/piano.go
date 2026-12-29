package main

import (
	"sort"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/findingkit"
)

// Gruppi del piano, nell'ordine in cui si presentano.
const (
	gruppoQuickWin = "quick-win" // sforzo basso, impatto almeno medio
	gruppoMajor    = "major"     // sforzo medio o alto, impatto alto o critico
	gruppoPlanned  = "planned"   // il resto, sforzo medio o alto
	gruppoFillIn   = "fill-in"   // sforzo basso, impatto basso
)

var ordineGruppi = map[string]int{gruppoQuickWin: 0, gruppoMajor: 1, gruppoPlanned: 2, gruppoFillIn: 3}

// scegli trova la voce più specifica per il finding: una voce con key batte
// una con la sola condizione KEV, che batte quella generica del kind. Fra due
// voci con key vince il pattern più preciso; a parità, la prima.
func scegli(kb []Voce, f plugincontract.Finding) (Voce, bool) {
	migliore, punti := Voce{}, -1
	kev := findingkit.Vero(f.Evidence["kev"])
	for _, v := range kb {
		if v.Kind != f.Kind || (v.EvidenceKEV && !kev) {
			continue
		}
		s := 0
		if len(v.Key) > 0 {
			best := -1
			for _, pat := range v.Key {
				if findingkit.Glob(pat, f.Key) && findingkit.Specificita(pat) > best {
					best = findingkit.Specificita(pat)
				}
			}
			if best < 0 {
				continue
			}
			s = 1000 + best
		}
		if v.EvidenceKEV {
			s += 500
		}
		if s > punti {
			migliore, punti = v, s
		}
	}
	return migliore, punti >= 0
}

// Azione è una voce della base di conoscenza applicata a un asset.
type Azione struct {
	Voce    Voce
	Asset   string
	Impatto plugincontract.Severity
	Gruppo  string
	Finding []plugincontract.Finding
}

func gruppo(sforzo string, impatto plugincontract.Severity) string {
	basso := sforzo == "low"
	switch {
	case basso && impatto.Rank() >= plugincontract.SeverityMedium.Rank():
		return gruppoQuickWin
	case !basso && impatto.Rank() >= plugincontract.SeverityHigh.Rank():
		return gruppoMajor
	case basso:
		return gruppoFillIn
	default:
		return gruppoPlanned
	}
}

func prima(a, b *Azione) bool {
	if ga, gb := ordineGruppi[a.Gruppo], ordineGruppi[b.Gruppo]; ga != gb {
		return ga < gb
	}
	if ra, rb := a.Impatto.Rank(), b.Impatto.Rank(); ra != rb {
		return ra > rb
	}
	// A parità di impatto, una vulnerabilità sfruttata attivamente va prima.
	if a.Voce.EvidenceKEV != b.Voce.EvidenceKEV {
		return a.Voce.EvidenceKEV
	}
	if sa, sb := rankSforzo[a.Voce.Effort], rankSforzo[b.Voce.Effort]; sa != sb {
		return sa < sb
	}
	if len(a.Finding) != len(b.Finding) {
		return len(a.Finding) > len(b.Finding)
	}
	if a.Voce.ID != b.Voce.ID {
		return a.Voce.ID < b.Voce.ID
	}
	return a.Asset < b.Asset
}

// Piano è il risultato di Pianifica.
type Piano struct {
	Azioni      []*Azione // per asset e voce, nell'ordine del piano
	SenzaVoce   []plugincontract.Finding
	SottoSoglia int
}

// Pianifica sceglie una voce per ogni finding e raggruppa per asset e voce.
func Pianifica(p parametri, fs []plugincontract.Finding) Piano {
	var pi Piano
	fs = append([]plugincontract.Finding(nil), fs...)
	findingkit.Ordina(fs)
	indice := map[string]*Azione{}
	for _, f := range fs {
		switch f.Kind {
		case findingkit.KindRisk, findingkit.KindCorrelation, findingkit.KindCompliance, findingkit.KindSLA, findingkit.KindRootCause:
			// I kind derivati riassumono altri finding: il rimedio è quello dei membri.
			continue
		}
		if f.Severity.Rank() < p.minimo.Rank() {
			pi.SottoSoglia++
			continue
		}
		v, ok := scegli(p.kb, f)
		if !ok {
			pi.SenzaVoce = append(pi.SenzaVoce, f)
			continue
		}
		h := findingkit.Host(f.Asset)
		k := h + "\x00" + v.ID
		a := indice[k]
		if a == nil {
			a = &Azione{Voce: v, Asset: h, Impatto: plugincontract.SeverityInfo}
			indice[k] = a
			pi.Azioni = append(pi.Azioni, a)
		}
		a.Finding = append(a.Finding, f)
		a.Impatto = findingkit.Massima(a.Impatto, f.Severity)
	}
	for _, a := range pi.Azioni {
		a.Gruppo = gruppo(a.Voce.Effort, a.Impatto)
	}
	sort.SliceStable(pi.Azioni, func(i, j int) bool { return prima(pi.Azioni[i], pi.Azioni[j]) })
	return pi
}
