package exposuregraph

// Le debolezze abilitanti e la gravità di un percorso.

import (
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/findingkit"
)

// maxAbilitanti è il tetto delle debolezze riportate per percorso.
const maxAbilitanti = 20

// chiudi calcola le debolezze abilitanti e la gravità del percorso: la più
// alta delle abilitanti (high se il bersaglio si raggiunge senza, con un
// arco di controllo dall'internet), un livello in più se il bersaglio ha
// criticità critical.
func chiudi(p *percorso) {
	viste := map[string]bool{}
	for i, n := range p.nodi {
		// Compromesso per una debolezza: entrato con un arco di
		// raggiungibilità (o è l'entry point senza un arco di controllo).
		perDebolezza := len(n.deboli) > 0 && (i == 0 || !p.archi[i-1].pivot)
		serve := i == len(p.nodi)-1 || p.archi[i].pivot
		if !perDebolezza || !serve {
			continue
		}
		for _, v := range n.deboli {
			if !viste[v.fp] && len(p.abilitanti) < maxAbilitanti {
				viste[v.fp] = true
				p.abilitanti = append(p.abilitanti, v)
			}
		}
	}
	p.sev = plugincontract.SeverityHigh
	if len(p.abilitanti) > 0 {
		p.sev = plugincontract.SeverityInfo
		for _, v := range p.abilitanti {
			p.sev = findingkit.Massima(p.sev, v.sev)
		}
	}
	if p.bersaglio().criticita == model.CriticalityCritical && p.sev.Rank() < plugincontract.SeverityCritical.Rank() {
		p.sev = findingkit.PerRank(p.sev.Rank() + 1)
	}
}
