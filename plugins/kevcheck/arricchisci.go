package main

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/enrich"
)

func (kevcheck) Execute(ctx context.Context, in plugincontract.Input) (plugincontract.Output, error) {
	var cfg config
	if err := enrich.LeggiConfig(in.Config, &cfg); err != nil {
		return plugincontract.Output{}, err
	}
	sev, ttlMin, timeout, err := opzioni(cfg)
	if err != nil {
		return plugincontract.Output{}, err
	}
	ing, err := enrich.LeggiFindings(in.Data)
	if err != nil {
		return plugincontract.Output{}, err
	}
	if !ing.Presente {
		return plugincontract.Output{}, fmt.Errorf("nessun finding in ingresso: collega l'uscita findings di cve-lookup o di un altro plugin")
	}

	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	sommario := map[string]any{"input": len(ing.Findings), "discarded": ing.Scartati}
	var avvisi []string
	dati := map[string]any{}

	// Nessuna CVE da controllare: non serve il catalogo, il controllo e'
	// banalmente completo.
	daControllare := 0
	for _, f := range ing.Findings {
		if _, ok := enrich.CVEDi(f); ok {
			daControllare++
		}
	}
	sommario["cves"] = daControllare
	var cat *catalogo
	if daControllare > 0 {
		var avviso string
		cat, avviso, err = Catalogo(ctx, time.Duration(ttlMin)*time.Minute)
		if err != nil {
			avvisi = append(avvisi, err.Error())
			sommario["warnings"] = avvisi
			sommario["source_ok"] = false
			dati[enrich.PortaSommario] = sommario
			dati[enrich.PortaRisultato] = []map[string]any{}
			enrich.Emetti(dati, ing, nil, nil, true, false)
			return plugincontract.Output{Data: dati, Render: enrich.Render(nil)}, nil
		}
		if avviso != "" {
			avvisi = append(avvisi, avviso)
		}
		sommario["catalog_version"] = cat.Versione
		sommario["catalog_date"] = cat.Data
		sommario["catalog_entries"] = len(cat.Voci)
	}

	tutti, toccati, righe := Arricchisci(ing.Findings, cat, sev)
	sommario["matched"] = len(toccati)
	sommario["source_ok"] = true
	if len(avvisi) > 0 {
		sommario["warnings"] = avvisi
	}
	dati[enrich.PortaSommario] = sommario
	dati[enrich.PortaRisultato] = righe
	enrich.Emetti(dati, ing, tutti, toccati, true, true)
	return plugincontract.Output{Data: dati, Render: enrich.Render(righe)}, nil
}

// opzioni valida la config e applica i default: gravita' minima, TTL della
// cache in minuti e timeout.
func opzioni(cfg config) (plugincontract.Severity, int, time.Duration, error) {
	sev, err := enrich.LeggiGravita("severity", cfg.Severity, plugincontract.SeverityCritical)
	if err != nil {
		return "", 0, 0, err
	}
	ttlMin, err := enrich.Intervallo("cache_ttl_minutes", cfg.CacheTTL, ttlDefault, 1, ttlMassimo)
	if err != nil {
		return "", 0, 0, err
	}
	timeout, err := enrich.Timeout(cfg.TimeoutMs)
	if err != nil {
		return "", 0, 0, err
	}
	return sev, ttlMin, timeout, nil
}

// Arricchisci applica il catalogo ai finding. cat nil = nessuna CVE.
func Arricchisci(fs []plugincontract.Finding, cat *catalogo, sev plugincontract.Severity) (tutti, toccati []plugincontract.Finding, righe []map[string]any) {
	righe = []map[string]any{}
	for _, f := range fs {
		f = enrich.Copia(f)
		// Un finding di scanner-import o di un advisory puo' avere piu' CVE
		// (evidence.cves): basta che una sia nel catalogo. In evidence va
		// quella usata in campagne ransomware, se c'e', altrimenti la prima.
		ids := enrich.CVEsDi(f)
		var (
			id     string
			v      voceKEV
			ok     bool
			nelKEV []string
		)
		if cat != nil {
			for _, c := range ids {
				x, trovata := cat.Voci[c]
				if !trovata {
					continue
				}
				nelKEV = append(nelKEV, c)
				if !ok || (!strings.EqualFold(v.Ransomware, "Known") && strings.EqualFold(x.Ransomware, "Known")) {
					id, v, ok = c, x, true
				}
			}
		}
		if !ok {
			tutti = append(tutti, f)
			continue
		}
		ev := map[string]any{
			"dateAdded":                  v.DataAggiunta,
			"dueDate":                    v.Scadenza,
			"knownRansomwareCampaignUse": v.Ransomware,
			"requiredAction":             enrich.Tronca(v.AzioneRichiesta, maxTestoKEV),
			"vulnerabilityName":          enrich.Tronca(v.Nome, 200),
			"vendorProject":              enrich.Tronca(v.Vendor, 100),
			"product":                    enrich.Tronca(v.Prodotto, 100),
		}
		if cat.Versione != "" {
			ev["catalogVersion"] = cat.Versione
		}
		if len(ids) > 1 {
			ev["cveID"] = id
			ev["cves"] = nelKEV
		}
		rif := []string{riferimentoK}
		for _, n := range strings.Fields(v.Note) {
			n = strings.TrimRight(n, ";,")
			if strings.HasPrefix(n, "https://") && len(rif) < 4 {
				rif = append(rif, n)
			}
		}
		enrich.Arricchisci(&f, "kev", ev, rif, sev)
		tutti = append(tutti, f)
		toccati = append(toccati, f)
		righe = append(righe, map[string]any{
			"asset": f.Asset, "cve": id, "severity": string(f.Severity),
			"date_added": v.DataAggiunta, "due_date": v.Scadenza,
			"ransomware": v.Ransomware, "vendor": v.Vendor, "product": v.Prodotto,
			"kind": f.Kind, "key": f.Key,
		})
	}
	enrich.Ordina(tutti)
	enrich.Ordina(toccati)
	sort.SliceStable(righe, func(i, j int) bool {
		if righe[i]["cve"] != righe[j]["cve"] {
			return righe[i]["cve"].(string) < righe[j]["cve"].(string)
		}
		return righe[i]["asset"].(string) < righe[j]["asset"].(string)
	})
	if tutti == nil {
		tutti = []plugincontract.Finding{}
	}
	return tutti, toccati, righe
}
