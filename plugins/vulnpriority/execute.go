package main

import (
	"context"
	"fmt"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/consegna"
	"go-va-continous-scanner/plugins/enrich"
	"go-va-continous-scanner/plugins/findingkit"
)

func (vulnpriority) Execute(ctx context.Context, in plugincontract.Input) (plugincontract.Output, error) {
	imp, err := leggiConfig(in.Config)
	if err != nil {
		return plugincontract.Output{}, err
	}
	imp.meta = in.AssetMeta
	r := findingkit.Raccogli(in.Data, findingkit.PorteIngresso...)
	if len(r.Porte) == 0 {
		return plugincontract.Output{}, fmt.Errorf("nessun finding in ingresso: collega la porta findings a cve-lookup, osv-lookup o un altro nodo con CVE")
	}
	// Il token si legge solo se serve: un errore qui (variabile vuota) e'
	// un errore di configurazione, non una fonte giu'.
	if imp.tokenEnv != "" {
		if imp.tokenVC, err = enrich.Chiave("vulncheck_token_env", imp.tokenEnv, true); err != nil {
			return plugincontract.Output{}, err
		}
	}

	ctx, cancel := context.WithTimeout(ctx, imp.timeout)
	defer cancel()

	gruppi, cves, senza := Raggruppa(r.Finding)
	sommario := map[string]any{
		"input": len(r.Finding), "ports": r.Porte, "discarded": r.Scartati, "without_cve": senza,
		"cves": len(cves), "assets_cves": len(gruppi),
	}
	var avvisi []string
	dati := map[string]any{}
	stato := map[string]any{}
	sommario["sources"] = stato

	// fallito chiude l'esecuzione senza findings: l'ingresso esce su
	// unchecked, la decisione resta quella dell'ultimo run riuscito.
	fallito := func(motivo string) (plugincontract.Output, error) {
		avvisi = append(avvisi, motivo)
		sommario["warnings"] = avvisi
		sommario["source_ok"] = false
		dati[enrich.PortaSommario] = sommario
		dati["decisions"] = []any{}
		dati[enrich.PortaNonControllati] = plugincontract.FindingsData(r.Finding)
		return plugincontract.Output{Data: dati, Render: enrich.Render(nil)}, nil
	}
	if r.Oltre > 0 {
		return fallito(fmt.Sprintf("%d finding oltre il limite di %d: controllo non completo", r.Oltre, findingkit.MaxFinding))
	}
	if len(cves) > imp.maxCVE {
		return fallito(fmt.Sprintf("%d CVE da valutare, oltre max_cves (%d): alza il tetto o filtra a monte", len(cves), imp.maxCVE))
	}

	var f fonti
	if len(cves) > 0 {
		var av []string
		f.adp, av, err = ADP(ctx, cves, imp.ttl)
		avvisi = append(avvisi, av...)
		if err != nil {
			stato["vulnrichment"] = "error"
			return fallito(err.Error())
		}
		stato["vulnrichment"] = "ok"
		if imp.usaKEV {
			c, avviso, err := CatalogoCISA(ctx, imp.ttl)
			if err != nil {
				stato["cisa_kev"] = "error"
				return fallito(err.Error())
			}
			if avviso != "" {
				avvisi = append(avvisi, avviso)
			}
			f.cisa = c
			stato["cisa_kev"] = "ok"
			sommario["cisa_kev_version"] = c.Versione
		}
		if imp.tokenVC != "" {
			c, avviso, err := CatalogoVulnCheck(ctx, imp.ttl, imp.tokenVC)
			if err != nil {
				stato["vulncheck_kev"] = "error"
				return fallito(consegna.Oscura(err.Error(), imp.tokenVC))
			}
			if avviso != "" {
				avvisi = append(avvisi, consegna.Oscura(avviso, imp.tokenVC))
			}
			f.vulncheck = c
			stato["vulncheck_kev"] = "ok"
			sommario["attribution"] = AttribuzioneVulnCheck
		}
	}

	decisioni, err := Valuta(imp, gruppi, f)
	if err != nil {
		return plugincontract.Output{}, err
	}
	conteggi := map[string]int{}
	var derivati, toccati []plugincontract.Finding
	visti := map[string]bool{}
	tabella := make([]any, 0, len(decisioni))
	righe := make([]map[string]any, 0, len(decisioni))
	senzaADP := 0
	for _, d := range decisioni {
		conteggi[d.Val.Decisione]++
		if d.Punti == nil {
			senzaADP++
		}
		sopra := rangoDecisione[d.Val.Decisione] >= rangoDecisione[imp.minDec]
		fp := ""
		if sopra {
			df := d.Finding()
			if df.Normalize() {
				derivati = append(derivati, df)
				fp = df.Fingerprint()
			}
			for _, m := range d.Gruppo.Membri {
				if visti[m.Fingerprint()] {
					continue
				}
				visti[m.Fingerprint()] = true
				m = enrich.Copia(m)
				enrich.Arricchisci(&m, "ssvc", d.evidenza(), []string{riferimentoSSVC}, "")
				toccati = append(toccati, m)
			}
		}
		riga := map[string]any{
			"decision": d.Val.Decisione, "severity": string(d.Gravita), "asset": d.Gruppo.Asset, "cve": d.Gruppo.CVE,
			"exploitation": d.Val.Sfruttamento, "automatable": d.Val.Automatizzabile, "technical_impact": d.Val.Impatto,
			"mission": d.Val.Missione, "ransomware": d.Ransomware,
		}
		righe = append(righe, riga)
		el := map[string]any{}
		for k, v := range riga {
			el[k] = v
		}
		el["mission_source"] = d.Val.FonteMissione
		el["exploitation_source"] = d.Val.FonteSfruttamento
		el["cisa_kev"], el["vulncheck_kev"] = d.CISAKEV, d.VulnCheck
		el["members"] = len(d.Gruppo.Membri)
		el["emitted"] = sopra
		if fp != "" {
			el["fingerprint"] = fp
		}
		tabella = append(tabella, el)
	}
	findingkit.Ordina(derivati)
	if derivati == nil {
		derivati = []plugincontract.Finding{}
	}

	sommario["decisions"] = conteggi
	sommario["without_adp"] = senzaADP
	sommario["emitted"] = len(derivati)
	sommario["min_decision"] = imp.minDec
	sommario["source_ok"] = true
	dati["decisions"] = tabella
	if len(toccati) > 0 {
		dati[enrich.PortaToccati] = plugincontract.FindingsData(toccati)
	}
	if findingkit.Completo(r, imp.attesi) {
		dati[plugincontract.FindingsPort] = plugincontract.FindingsData(derivati)
	} else {
		avvisi = append(avvisi, fmt.Sprintf("arrivati %d ingressi su %d attesi: finding ssvc non emessi", len(r.Porte), max(imp.attesi, 1)))
	}
	if len(avvisi) > 0 {
		sommario["warnings"] = avvisi
	}
	dati[enrich.PortaSommario] = sommario
	return plugincontract.Output{Data: dati, Render: enrich.Render(righe)}, nil
}
