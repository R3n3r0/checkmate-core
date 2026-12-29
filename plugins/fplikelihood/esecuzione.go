package main

import (
	"context"
	"encoding/json"
	"fmt"
	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/findingkit"
	"sort"
	"strings"
)

// Execute valuta i finding, propone il triage e salva la cache nello stato.
func (fpLikelihood) Execute(ctx context.Context, in plugincontract.Input) (plugincontract.Output, error) {
	p, err := leggiConfig(in.Config)
	if err != nil {
		return plugincontract.Output{}, err
	}
	dallo := caricaStato(in.State)
	r := findingkit.Raccogli(in.Data, findingkit.PorteIngresso...)
	if len(r.Porte) == 0 {
		return plugincontract.Output{}, fmt.Errorf("nessun finding in ingresso: collega la porta findings a un nodo che produce CVE")
	}
	_, conPacchetti := in.Data["packages"]
	conPacchetti = conPacchetti && in.Data["packages"] != nil
	inv, scartate := LeggiInventario(in.Data["packages"])
	srv := LeggiServizi(in.Data["services"])

	// Finding da valutare e contesto di ognuno.
	var vals []*Valutazione
	senzaCVE, fuoriKind := 0, 0
	perFonte := map[string]map[string]bool{}
	for _, f := range r.Finding {
		if kindDerivato(f.Kind) || !p.kinds[f.Kind] {
			fuoriKind++
			continue
		}
		cves := cveDi(f)
		if len(cves) == 0 {
			senzaCVE++
			continue
		}
		v := &Valutazione{Finding: f, CVE: cves, Contesto: Risolvi(p.ctx, f, inv, srv)}
		if ok, motivo := pronto(v.Contesto, p.fonti); !ok {
			v.Esito, v.Probabilita, v.Motivo = esitoIgnoto, -1, motivo
		} else {
			v.Fonte = v.Contesto.Distro.Famiglia
			if perFonte[v.Fonte] == nil {
				perFonte[v.Fonte] = map[string]bool{}
			}
			for _, c := range cves {
				perFonte[v.Fonte][c] = true
			}
		}
		vals = append(vals, v)
	}

	// Tetto alle CVE: oltre, le prime max_cves in ordine e il controllo non
	// e' completo.
	richieste := map[string][]string{}
	totale, tagliate := 0, 0
	for _, fonte := range ordinaChiavi(perFonte) {
		for _, c := range ordinaChiavi(perFonte[fonte]) {
			if totale >= p.maxCVE {
				tagliate++
				continue
			}
			totale++
			richieste[fonte] = append(richieste[fonte], c)
		}
	}

	cctx, cancel := context.WithTimeout(ctx, p.timeout)
	defer cancel()
	cl := nuovoClient()
	dati, esiti := cl.Raccogli(cctx, richieste, p.ttl)
	if err := ctx.Err(); err != nil {
		return plugincontract.Output{}, err
	}
	errori := 0
	var avvisi []string
	for _, e := range esiti {
		errori += e.Errori
		if e.Avviso != "" {
			avvisi = append(avvisi, e.Avviso)
		}
	}
	for _, v := range vals {
		if v.Fonte != "" {
			Valuta(v, dati[v.Fonte])
		}
	}

	// Ordine stabile: dalla probabilita' piu' alta, poi asset, kind, key.
	sort.SliceStable(vals, func(i, j int) bool {
		a, b := vals[i], vals[j]
		if a.Probabilita != b.Probabilita {
			return a.Probabilita > b.Probabilita
		}
		if x, y := strings.ToLower(a.Finding.Asset), strings.ToLower(b.Finding.Asset); x != y {
			return x < y
		}
		if a.Finding.Kind != b.Finding.Kind {
			return a.Finding.Kind < b.Finding.Kind
		}
		return a.Finding.Key < b.Finding.Key
	})

	righe := make([]any, 0, len(vals))
	render := make([]map[string]any, 0, min(len(vals), maxRigheRender))
	proposte := []any{}
	var candidati []plugincontract.Finding
	conteggi := map[string]int{}
	for _, v := range vals {
		conteggi[v.Esito]++
		riga := rigaValutazione(v)
		propone := (v.Esito == esitoCorretto || v.Esito == esitoNonAffetto) && v.Probabilita >= p.minimo
		riga["proposed"] = propone
		righe = append(righe, riga)
		if len(render) < maxRigheRender {
			render = append(render, map[string]any{
				"verdict": v.Esito, "likelihood": riga["likelihood"], "asset": v.Finding.Asset, "kind": v.Finding.Kind,
				"key": v.Finding.Key, "distro": v.Contesto.Distro.String(), "package": riga["package"],
				"installed": v.Contesto.Installata, "fixed_version": riga["fixed_version"], "source": v.Fonte,
			})
		}
		if !propone {
			continue
		}
		proposte = append(proposte, proposta(v))
		if f := candidato(v); f.Normalize() {
			candidati = append(candidati, f)
		}
	}

	stato := map[string]any{
		"inputs": r.Porte, "findings_in": len(r.Finding), "evaluated": len(vals), "without_cve": senzaCVE,
		"other_kinds": fuoriKind, "discarded": r.Scartati, "over_limit": r.Oltre, "verdicts": conteggi,
		"proposals": len(proposte), "min_likelihood": p.minimo, "cves": totale, "cves_over_limit": tagliate,
		"sources": esiti, "requests": cl.Richieste, "inventory_hosts": len(inv), "inventory_discarded": scartate,
		"service_hosts": len(srv), "state_entries_loaded": dallo,
		"note": "Le proposte non cambiano nulla: il triage si applica dalla console. Nessun finding è filtrato.",
	}
	dataOut := map[string]any{"proposals": proposte, "assessments": righe}
	completo := findingkit.Completo(r, p.attesi) && r.Oltre == 0 && tagliate == 0 && errori == 0 && (!p.richPkg || conPacchetti)
	if completo {
		dataOut[plugincontract.FindingsPort] = plugincontract.FindingsData(candidati)
	} else {
		motivi := []string{}
		if !findingkit.Completo(r, p.attesi) {
			motivi = append(motivi, fmt.Sprintf("arrivati %d ingressi su %d attesi", len(r.Porte), max(p.attesi, 1)))
		}
		if r.Oltre > 0 || tagliate > 0 {
			motivi = append(motivi, "finding o CVE oltre il limite")
		}
		if errori > 0 {
			motivi = append(motivi, fmt.Sprintf("%d CVE non lette dalle fonti", errori))
		}
		if p.richPkg && !conPacchetti {
			motivi = append(motivi, "inventario dei pacchetti assente con require_packages")
		}
		avvisi = append(avvisi, "controllo incompleto ("+strings.Join(motivi, ", ")+"): finding fp-candidate non emessi")
	}
	if len(avvisi) > 0 {
		stato["warnings"] = avvisi
	}
	dataOut["summary"] = stato

	// Stato: le voci di cache delle CVE di questo run.
	var chiavi []string
	for fonte, l := range richieste {
		for _, c := range l {
			chiavi = append(chiavi, chiaveCache(fonte, c))
		}
	}
	rend, _ := json.Marshal(map[string]any{"rows": render})
	return plugincontract.Output{Data: dataOut, Render: rend, State: scriviStato(chiavi)}, nil
}
