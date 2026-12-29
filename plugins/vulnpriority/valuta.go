package main

import (
	"sort"
	"strings"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/enrich"
)

// fonti sono i dati raccolti per le CVE.
type fonti struct {
	adp       map[string]*PuntiSSVC
	cisa      *catalogoKEV
	vulncheck *catalogoKEV
}

// Decisione e' una riga della tabella decisions.
type Decisione struct {
	Gruppo     *gruppo
	Val        Valutazione
	Gravita    plugincontract.Severity
	CISAKEV    bool
	VulnCheck  bool
	Ransomware bool
	Punti      *PuntiSSVC
}

// Valuta decide ogni gruppo.
func Valuta(imp impostazioni, gruppi []*gruppo, f fonti) ([]Decisione, error) {
	out := make([]Decisione, 0, len(gruppi))
	for _, g := range gruppi {
		d := Decisione{Gruppo: g, Punti: f.adp[g.CVE]}
		inKEV := ""
		if f.cisa != nil {
			if v, ok := f.cisa.Voci[g.CVE]; ok {
				d.CISAKEV, inKEV = true, "cisa-kev"
				d.Ransomware = d.Ransomware || v.Ransomware
			}
		}
		if f.vulncheck != nil {
			if v, ok := f.vulncheck.Voci[g.CVE]; ok {
				d.VulnCheck = true
				if inKEV == "" {
					inKEV = "vulncheck-kev"
				}
				d.Ransomware = d.Ransomware || v.Ransomware
			}
		}
		missione, fonte := imp.missioneDi(g.Asset)
		val, err := Decidi(d.Punti, inKEV, missione, fonte)
		if err != nil {
			return nil, err
		}
		d.Val = val
		d.Gravita = gravitaDecisione[val.Decisione]
		for _, m := range g.Membri {
			d.Gravita = enrich.Max(d.Gravita, m.Severity)
		}
		out = append(out, d)
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if ra, rb := rangoDecisione[a.Val.Decisione], rangoDecisione[b.Val.Decisione]; ra != rb {
			return ra > rb
		}
		if a.Gravita.Rank() != b.Gravita.Rank() {
			return a.Gravita.Rank() > b.Gravita.Rank()
		}
		if x, y := strings.ToLower(a.Gruppo.Asset), strings.ToLower(b.Gruppo.Asset); x != y {
			return x < y
		}
		return a.Gruppo.CVE < b.Gruppo.CVE
	})
	return out, nil
}
