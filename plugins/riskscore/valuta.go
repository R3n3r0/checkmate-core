package main

import (
	"fmt"
	"sort"
	"strings"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/findingkit"
)

// esposizioni indicizza open-port e internet-exposure per host e porta. La
// porta 0 di internet-exposure vale per tutto l'asset.
type esposizioni struct {
	porte    map[string]map[int]bool
	internet map[string]map[int]bool
}

func indicizza(fs []plugincontract.Finding) esposizioni {
	e := esposizioni{porte: map[string]map[int]bool{}, internet: map[string]map[int]bool{}}
	for _, f := range fs {
		var dst map[string]map[int]bool
		switch f.Kind {
		case kindPorta:
			dst = e.porte
		case kindInternet:
			dst = e.internet
		default:
			continue
		}
		h := findingkit.Host(f.Asset)
		if dst[h] == nil {
			dst[h] = map[int]bool{}
		}
		dst[h][findingkit.Porta(f)] = true
	}
	return e
}

func (e esposizioni) fattore(p parametri, h string, porta int) (float64, string) {
	if net := e.internet[h]; net != nil && (net[0] || (porta > 0 && net[porta])) {
		return p.espNet, "esposto su Internet"
	}
	if porta > 0 && e.porte[h][porta] {
		return p.espPorta, fmt.Sprintf("porta %d aperta", porta)
	}
	return 1, ""
}

// criticitaDi sceglie il peso dell'asset: fra i pattern che corrispondono
// all'asset così com'è o al suo host vince il più specifico; a parità, il
// primo in ordine alfabetico. Senza pattern, la criticità dell'host nella
// pagina Asset (regola "asset_meta:<criticità>"); senza nemmeno quella, il
// default.
func criticitaDi(p parametri, asset string) (float64, string) {
	h := findingkit.Host(asset)
	scelto, spec := "", -1
	for pat := range p.criticita {
		if !findingkit.Glob(pat, asset) && !findingkit.Glob(pat, h) {
			continue
		}
		s := findingkit.Specificita(pat)
		if s > spec || (s == spec && pat < scelto) {
			scelto, spec = pat, s
		}
	}
	if spec < 0 {
		if p.usaMeta {
			if m, ok := p.meta[plugincontract.HostOf(asset)]; ok {
				if w, ok := p.pesiMeta[m.Criticality]; ok {
					return w, "asset_meta:" + m.Criticality
				}
			}
		}
		return p.critBase, ""
	}
	return p.criticita[scelto], scelto
}

// epssDi legge evidence.epss: un numero, una stringa, o un oggetto con score/epss.
func epssDi(ev map[string]any) (float64, bool) {
	v, ok := ev["epss"]
	if !ok {
		return 0, false
	}
	if m, isMap := v.(map[string]any); isMap {
		if s, ok := m["score"]; ok {
			v = s
		} else {
			v = m["epss"]
		}
	}
	n, ok := findingkit.Numero(v)
	if !ok || n < 0 {
		return 0, false
	}
	if n > 1 && n <= 100 {
		n /= 100
	}
	if n > 1 {
		return 0, false
	}
	return n, true
}

// Valuta calcola il punteggio di ogni finding.
func Valuta(p parametri, fs []plugincontract.Finding) []Voce {
	esp := indicizza(fs)
	voci := make([]Voce, 0, len(fs))
	for _, f := range fs {
		h := findingkit.Host(f.Asset)
		fa := Fattori{Peso: p.pesi[f.Severity], Sfruttabilita: 1}
		parti := []string{fmt.Sprintf("%s (%s)", f.Severity, num(fa.Peso))}
		if findingkit.Vero(f.Evidence["kev"]) {
			fa.KEV = true
			fa.Sfruttabilita *= p.kev
			parti = append(parti, "KEV ×"+num(p.kev))
		}
		// Un exploit pubblico rende la CVE sfruttabile, il KEV dice che lo è
		// già: con entrambi vale solo il fattore KEV.
		if findingkit.Vero(f.Evidence["exploit_public"]) {
			fa.Exploit = true
			if !fa.KEV {
				fa.Sfruttabilita *= p.exploit
				parti = append(parti, "exploit pubblico ×"+num(p.exploit))
			}
		}
		if e, ok := epssDi(f.Evidence); ok {
			fa.EPSS = e
			fa.Sfruttabilita *= 1 + e
			parti = append(parti, fmt.Sprintf("EPSS %s ×%s", num(e), num(1+e)))
		}
		fa.Esposizione, fa.MotivoEsp = esp.fattore(p, h, findingkit.Porta(f))
		if fa.MotivoEsp != "" {
			parti = append(parti, fa.MotivoEsp+" ×"+num(fa.Esposizione))
		}
		fa.Criticita, fa.RegolaCrit = criticitaDi(p, f.Asset)
		if fa.RegolaCrit != "" {
			parti = append(parti, fmt.Sprintf("criticità %s (%s)", num(fa.Criticita), fa.RegolaCrit))
		} else if fa.Criticita != 1 {
			parti = append(parti, "criticità di default "+num(fa.Criticita))
		}
		fa.Sfruttabilita = findingkit.Arrotonda(fa.Sfruttabilita)
		punti := findingkit.Arrotonda(fa.Peso * fa.Sfruttabilita * fa.Esposizione * fa.Criticita)
		voci = append(voci, Voce{
			Finding: f, Host: h, Punteggio: punti, Fattori: fa,
			Spiegazione: strings.Join(parti, " × ") + " = " + num(punti),
		})
	}
	sort.SliceStable(voci, func(i, j int) bool {
		a, b := voci[i], voci[j]
		if a.Punteggio != b.Punteggio {
			return a.Punteggio > b.Punteggio
		}
		if ra, rb := a.Finding.Severity.Rank(), b.Finding.Severity.Rank(); ra != rb {
			return ra > rb
		}
		if a.Host != b.Host {
			return a.Host < b.Host
		}
		if a.Finding.Kind != b.Finding.Kind {
			return a.Finding.Kind < b.Finding.Kind
		}
		if a.Finding.Key != b.Finding.Key {
			return a.Finding.Key < b.Finding.Key
		}
		return strings.ToLower(a.Finding.Asset) < strings.ToLower(b.Finding.Asset)
	})
	return voci
}
