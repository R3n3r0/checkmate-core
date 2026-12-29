package main

import (
	"context"
	"encoding/json"
	"fmt"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/cloudranges"
	"go-va-continous-scanner/plugins/findingkit"
)

func (surfacescope) Execute(ctx context.Context, in plugincontract.Input) (plugincontract.Output, error) {
	cfg, err := leggiConfig(in.Config)
	if err != nil {
		return plugincontract.Output{}, err
	}
	amb, err := nuovoAmbito(cfg, cloudranges.Tutti)
	if err != nil {
		return plugincontract.Output{}, err
	}
	if err := ctx.Err(); err != nil {
		return plugincontract.Output{}, fmt.Errorf("esecuzione annullata: %v", err)
	}

	// Discovery.
	rac, arrivate, ricercaParziale, avvisi, err := raccogliDiscovery(in, cfg)
	if err != nil {
		return plugincontract.Output{}, err
	}

	// Inventario dichiarato.
	var inv *inventario
	if v, ok := in.Data[portaInventario]; ok && v != nil {
		inv = nuovoInventario()
		nonValide, oltre := 0, false
		estrai(v, 0, func(s string) {
			if inv.voci >= maxVociInv {
				oltre = true
				return
			}
			if !inv.aggiungi(s) {
				nonValide++
			}
		})
		if oltre {
			avvisi = append(avvisi, fmt.Sprintf("inventario oltre %d voci: le altre sono ignorate e i finding shadow-asset non vengono emessi", maxVociInv))
			rac.troncato = true
		}
		if nonValide > 0 {
			avvisi = append(avvisi, fmt.Sprintf("%d voci dell'inventario non sono nomi, domini, IP o CIDR e sono state ignorate", nonValide))
		}
	}

	// Etichette cloud: solo se ci sono IP e servono.
	voci := make([]*voce, 0, len(rac.ordine))
	ciSonoIP := false
	for _, k := range rac.ordine {
		v := rac.voci[k]
		voci = append(voci, v)
		ciSonoIP = ciSonoIP || v.IP.IsValid()
	}
	var fonti []cloudranges.Fonte
	if ciSonoIP && (cfg.CloudLabels == nil || *cfg.CloudLabels || len(amb.escProvider) > 0) {
		idx, f, err := caricaIndice(ctx)
		if err != nil {
			if len(amb.escProvider) > 0 {
				return plugincontract.Output{}, fmt.Errorf("elenchi cloud non disponibili, necessari per exclude_providers: %v", err)
			}
			avvisi = append(avvisi, "etichette cloud non disponibili: "+tronca(err.Error(), 200))
		} else {
			fonti = f
			for _, v := range voci {
				if v.IP.IsValid() {
					e := idx.Cerca(v.IP)
					if len(e) > maxEtichetteIP {
						e = e[:maxEtichetteIP]
					}
					v.Cloud = e
				}
			}
		}
	}

	// Scope.
	for _, v := range voci {
		v.Dentro, v.Motivo = amb.valuta(v.candidato, v.provider())
	}
	if cfg.DeriveURLs {
		conURL := map[string]bool{}
		for _, v := range voci {
			if v.Tipo == tipoURL && v.Dentro {
				conURL[v.Host] = true
			}
		}
		for _, v := range append([]*voce{}, voci...) {
			if v.Tipo != tipoNome || !v.Dentro || conURL[v.Host] {
				continue
			}
			u := &voce{candidato: candidato{Tipo: tipoURL, Valore: "https://" + v.Host, Host: v.Host}, Sorgenti: map[string]bool{"derived": true}, Dentro: true}
			if _, gia := rac.voci[tipoURL+"\x00"+u.Valore]; !gia {
				voci = append(voci, u)
			}
		}
	}
	ordinaCandidati(voci)

	e := ripartisci(voci, cfg, inv)
	host, urls, assets, fuori := e.host, e.urls, e.assets, e.fuori
	righe := e.righe
	fuoriTot, urlOltre, ombra := e.fuoriTot, e.urlOltre, e.ombra
	perTipo, perFonte, perMotivo := e.perTipo, e.perFonte, e.perMotivo
	findings := e.findings
	if len(host) > cfg.MaxItems {
		return plugincontract.Output{}, fmt.Errorf("%d host nello scope, oltre max_items (%d): restringi lo scope (domains, cidrs, exclude) o alza max_items fino a %d", len(host), cfg.MaxItems, maxItemsDefault)
	}
	if urlOltre > 0 {
		avvisi = append(avvisi, fmt.Sprintf("%d URL oltre %d non riportate", urlOltre, maxURL))
	}
	if fuoriTot > maxFuoriScope {
		avvisi = append(avvisi, fmt.Sprintf("%d asset fuori scope, riportati i primi %d", fuoriTot, maxFuoriScope))
	}

	// I finding shadow-asset si emettono solo se il quadro e' completo: con
	// l'inventario collegato, tutte le fonti attese arrivate e nessun tetto
	// superato. Altrimenti gli shadow asset del run precedente verrebbero
	// risolti come se fossero spariti.
	emetti := inv != nil && !rac.troncato && !ricercaParziale && len(arrivate) >= cfg.ExpectedInputs
	switch {
	case inv == nil:
	case ricercaParziale:
		avvisi = append(avvisi, "la ricerca su search è parziale (budget di crediti o max_results di internet-search-discovery): i finding shadow-asset non vengono emessi")
	case len(arrivate) < cfg.ExpectedInputs:
		avvisi = append(avvisi, fmt.Sprintf("arrivate %d fonti di discovery su %d attese (expected_inputs): i finding shadow-asset non vengono emessi", len(arrivate), cfg.ExpectedInputs))
	}

	sommario := map[string]any{
		"in_scope": len(host) + len(urls), "hosts": len(host), "urls": len(urls),
		"out_of_scope": fuoriTot, "by_type": perTipo, "by_source": perFonte, "by_reason": perMotivo,
		"inputs": arrivate, "values_read": rac.letti, "discarded": rac.scartati, "networks_ignored": rac.reti,
		"truncated": rac.troncato, "search_partial": ricercaParziale, "scope": map[string]any{"domains": amb.domini, "cidrs": testiReti(amb.reti)},
		"inventory": inv != nil,
	}
	if inv != nil {
		sommario["inventory_entries"] = inv.voci
		sommario["shadow_assets"] = ombra
	}
	if len(fonti) > 0 {
		sommario["cloud_sources"] = fonti
	}
	if len(avvisi) > 0 {
		sommario["warnings"] = avvisi
	}
	if len(righe) > maxRigheRender {
		righe = righe[:maxRigheRender]
	}
	render, _ := json.Marshal(map[string]any{"rows": righe, "warnings": avvisi})

	dati := map[string]any{
		"hosts":        nonNil(host),
		"urls":         nonNil(urls),
		"assets":       nonNil(assets),
		"out_of_scope": nonNil(fuori),
		"summary":      sommario,
	}
	if emetti {
		findingkit.Ordina(findings)
		dati[plugincontract.FindingsPort] = plugincontract.FindingsData(findings)
	}
	out := plugincontract.Output{Data: dati, Render: render}
	if (cfg.Iterate == nil || *cfg.Iterate) && len(host) > 0 {
		out.Items, out.ItemsPort = host, portaHost
	}
	return out, nil
}
