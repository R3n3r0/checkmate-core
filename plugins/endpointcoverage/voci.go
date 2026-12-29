package main

import (
	"encoding/json"
	"fmt"

	"go-va-continous-scanner/plugins/findingkit"
)

// campiNome e campiIP sono i campi degli oggetti in ingresso da cui si
// leggono nomi e indirizzi: quelli di smb-audit (hosts), port-scan (result),
// ad-ldap-audit (computers) e dei CSV piu' comuni.
var (
	campiNome = []string{"hostname", "dns_hostname", "dns_name", "fqdn", "netbios_name", "name", "computer", "device"}
	campiIP   = []string{"ip", "ip_address", "address", "addr"}
)

// RaccogliVoci legge gli host da discovered e computers e unisce quelli che
// condividono un FQDN o un IP. troncati dice se gli host superano
// max_discovered.
func RaccogliVoci(scoperti, computer any, o opzioni) ([]*Voce, []string, bool, error) {
	var avvisi []string
	var voci []*Voce
	perChiave := map[string]*Voce{}
	troncati := false
	aggiungi := func(v *Voce) {
		if v == nil {
			return
		}
		if escluso(v, o.cfg.Escludi) {
			return
		}
		for k := range v.chiavi {
			if prima := perChiave[k]; prima != nil {
				prima.unisci(v)
				for k2 := range v.chiavi {
					perChiave[k2] = prima
				}
				return
			}
		}
		if len(voci) >= o.maxScoperti {
			troncati = true
			return
		}
		voci = append(voci, v)
		for k := range v.chiavi {
			perChiave[k] = v
		}
	}
	scartati := 0
	if scoperti != nil {
		for _, x := range appiattisci(normalizza(scoperti), 0) {
			v := voceDa(x, o.cfg.HostPath, "discovered")
			if v == nil {
				scartati++
				continue
			}
			aggiungi(v)
		}
	}
	saltati := 0
	if computer != nil {
		for _, x := range appiattisci(normalizza(computer), 0) {
			m, ok := x.(map[string]any)
			if !ok {
				scartati++
				continue
			}
			// I computer di AD disabilitati o stantii sono quasi sempre
			// macchine che non esistono piu'.
			if !o.cfg.ComputerStantii && (findingkit.Vero(m["stale"]) || m["enabled"] == false) {
				saltati++
				continue
			}
			v := voceDa(m, "", "active-directory")
			if v == nil {
				scartati++
				continue
			}
			v.OS = pulisci(findingkit.Testo(m["os"]), 80)
			aggiungi(v)
		}
	}
	if scartati > 0 {
		avvisi = append(avvisi, fmt.Sprintf("%d elementi in ingresso senza un host riconoscibile", scartati))
	}
	if saltati > 0 {
		avvisi = append(avvisi, fmt.Sprintf("%d computer di AD stantii o disabilitati non valutati (include_stale_computers)", saltati))
	}
	return voci, avvisi, troncati, nil
}

// normalizza passa da JSON: nel runtime .so arrivano i tipi Go del plugin a
// monte.
func normalizza(v any) any {
	b, err := json.Marshal(v)
	if err != nil {
		return nil
	}
	var out any
	json.Unmarshal(b, &out)
	return out
}

// appiattisci scende nelle liste (collect produce liste di liste) fino a tre
// livelli.
func appiattisci(v any, prof int) []any {
	l, ok := v.([]any)
	if !ok {
		if v == nil {
			return nil
		}
		return []any{v}
	}
	if prof >= 3 {
		return nil
	}
	var out []any
	for _, x := range l {
		out = append(out, appiattisci(x, prof+1)...)
	}
	return out
}
