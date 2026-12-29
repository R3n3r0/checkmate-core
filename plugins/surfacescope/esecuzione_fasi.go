package main

import (
	"fmt"

	"go-va-continous-scanner/plugincontract"
)

// raccogliDiscovery legge le porte di discovery e costruisce la raccolta dei
// candidati. Ritorna la raccolta, le porte arrivate, se la ricerca su search e'
// parziale e gli avvisi sui valori ignorati. Se nessuna fonte di discovery e'
// collegata ritorna un errore.
func raccogliDiscovery(in plugincontract.Input, cfg config) (*raccolta, []string, bool, []string, error) {
	rac := &raccolta{voci: map[string]*voce{}}
	var arrivate []string
	// ricercaParziale: internet-search-discovery ha raggiunto il budget di
	// crediti o max_results e manda {"values": [...], "partial": true}. Gli
	// host passano, ma l'elenco non e' completo e gli shadow-asset non si
	// emettono (li risolverebbe come spariti).
	ricercaParziale := false
	for _, p := range portePlurali {
		v, ok := in.Data[p]
		if !ok || v == nil {
			continue
		}
		if p == portaRicerca {
			if m, ok := v.(map[string]any); ok {
				if parz, _ := m["partial"].(bool); parz {
					ricercaParziale = true
				}
				if vals, ok := m["values"]; ok {
					v = vals
				}
			}
		}
		arrivate = append(arrivate, p)
		etichetta := p
		if l := cfg.Labels[p]; l != "" {
			etichetta = l
		}
		estrai(v, 0, func(s string) { rac.valore(s, etichetta) })
	}
	if len(arrivate) == 0 {
		return nil, nil, false, nil, fmt.Errorf("nessuna fonte di discovery: collega un nodo alla porta sources (o internet-search-discovery a search)")
	}
	var avvisi []string
	if rac.troncato {
		avvisi = append(avvisi, fmt.Sprintf("oltre %d valori in ingresso: l'elenco e' incompleto e i finding shadow-asset non vengono emessi", maxCandidati))
	}
	if rac.reti > 0 {
		avvisi = append(avvisi, fmt.Sprintf("%d reti CIDR in ingresso ignorate: surface-scope non espande le reti, indicale in cidrs per lo scope", rac.reti))
	}
	if rac.scartati > 0 {
		avvisi = append(avvisi, fmt.Sprintf("%d valori in ingresso non sono nomi, IP o URL http/https e sono stati ignorati", rac.scartati))
	}
	return rac, arrivate, ricercaParziale, avvisi, nil
}

// esitoClassifica raccoglie i risultati della ripartizione dei candidati tra
// host, URL e asset fuori scope.
type esitoClassifica struct {
	host, urls, assets, fuori    []any
	righe                        []map[string]any
	fuoriTot, urlOltre, ombra    int
	perTipo, perFonte, perMotivo map[string]int
	findings                     []plugincontract.Finding
}

// ripartisci separa i candidati in scope/fuori scope, popola righe di render e
// conteggi, e produce i finding shadow-asset per gli host non noti
// all'inventario.
func ripartisci(voci []*voce, cfg config, inv *inventario) esitoClassifica {
	e := esitoClassifica{
		righe:     []map[string]any{},
		perTipo:   map[string]int{},
		perFonte:  map[string]int{},
		perMotivo: map[string]int{},
		findings:  []plugincontract.Finding{},
	}
	sevOmbra := plugincontract.Severity(cfg.ShadowSeverity)
	for _, v := range voci {
		for s := range v.Sorgenti {
			e.perFonte[s]++
		}
		if !v.Dentro {
			e.fuoriTot++
			e.perMotivo[v.Motivo]++
			if len(e.fuori) < maxFuoriScope {
				e.fuori = append(e.fuori, v.mappa())
			}
			e.righe = append(e.righe, riga(v, "out"))
			continue
		}
		e.perTipo[v.Tipo]++
		if v.Tipo == tipoURL {
			if len(e.urls) >= maxURL {
				e.urlOltre++
				continue
			}
			e.urls = append(e.urls, v.Valore)
			e.assets = append(e.assets, v.mappa())
			e.righe = append(e.righe, riga(v, "in"))
			continue
		}
		e.host = append(e.host, v.Host)
		if inv != nil {
			noto := inv.contiene(v.candidato)
			v.Inventario = &noto
			if !noto {
				e.ombra++
				if f, ok := findingOmbra(v, sevOmbra); ok {
					e.findings = append(e.findings, f)
				}
			}
		}
		e.assets = append(e.assets, v.mappa())
		e.righe = append(e.righe, riga(v, "in"))
	}
	return e
}
