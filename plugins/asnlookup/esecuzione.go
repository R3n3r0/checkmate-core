package main

import (
	"context"
	"fmt"
	"net/netip"
	"sort"
	"strings"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/enrich"
)

func (asnlookup) Execute(ctx context.Context, in plugincontract.Input) (plugincontract.Output, error) {
	o, err := leggiConfig(in.Config)
	if err != nil {
		return plugincontract.Output{}, err
	}
	base, err := enrich.BaseURL(EnvURLRIPEstat, urlRIPEstat)
	if err != nil {
		return plugincontract.Output{}, err
	}
	ing, err := enrich.LeggiFindings(in.Data)
	if err != nil {
		return plugincontract.Output{}, err
	}
	assetPresenti := in.Data[enrich.PortaAsset] != nil
	if !ing.Presente && !assetPresenti {
		return plugincontract.Output{}, fmt.Errorf("nessun asset in ingresso: collega la porta assets o findings")
	}
	racc, err := enrich.RaccogliAsset(in.Data, ing.Findings, o.max)
	if err != nil {
		return plugincontract.Output{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, o.timeout)
	defer cancel()
	c := &clientRIPE{base: base, hc: enrich.Client()}
	r := nuovoRisolutore(dnsTimeout)

	completo := true
	var avvisi, saltati []string
	righe := []map[string]any{}
	var propri enrich.Insieme
	regola := o.paesi != nil || o.asn != nil

	for _, a := range racc.Asset {
		ips := []netip.Addr{a.IP}
		if a.Dominio() {
			if !o.risolvi {
				saltati = append(saltati, a.Nome+": nome non risolto (resolve_hostnames spento)")
				continue
			}
			ips, err = enrich.RisolviIP(ctx, r, a.Nome, dnsTimeout, maxIPPerNome)
			if err != nil {
				completo = false
				avvisi = append(avvisi, fmt.Sprintf("%s: risoluzione fallita (%s)", a.Nome, enrich.ErroreDNS(err)))
				righe = append(righe, map[string]any{"asset": a.Nome, "status": "dns-error"})
				continue
			}
			if len(ips) == 0 {
				righe = append(righe, map[string]any{"asset": a.Nome, "status": "nxdomain"})
			}
		}
		var fuori []map[string]any
		for _, ip := range ips {
			riga := map[string]any{"asset": a.Nome, "ip": ip.String()}
			if !enrich.Pubblico(ip) {
				riga["status"] = "not-public"
				righe = append(righe, riga)
				continue
			}
			rete, err := c.Cerca(ctx, ip, o.geo)
			if err != nil {
				completo = false
				avvisi = append(avvisi, fmt.Sprintf("%s: %v", ip, err))
				riga["status"] = "error"
				righe = append(righe, riga)
				if ctx.Err() != nil {
					break
				}
				continue
			}
			var holders []string
			for _, x := range rete.ASN {
				if h := rete.Holder[x]; h != "" {
					holders = append(holders, h)
				}
			}
			riga["asn"] = asnTesto(rete.ASN)
			riga["holder"] = strings.Join(holders, "; ")
			riga["prefix"] = rete.Prefix
			riga["country"] = rete.Paese
			riga["status"] = "ok"
			if regola {
				if m := violazione(o, rete); m != "" {
					riga["status"] = "unexpected"
					riga["reason"] = m
					fuori = append(fuori, map[string]any{
						"ip": ip.String(), "asn": rete.ASN, "holder": holders,
						"prefix": rete.Prefix, "country": rete.Paese, "reason": m,
					})
				} else if o.paesi != nil && rete.Paese == "" {
					riga["status"] = "unknown-country"
				}
			}
			righe = append(righe, riga)
		}
		if len(fuori) > 0 {
			propri.Aggiungi(finding(a, fuori, o))
		}
		if ctx.Err() != nil {
			completo = false
			avvisi = append(avvisi, "tempo esaurito")
			break
		}
	}

	toccati := append([]plugincontract.Finding(nil), propri.Lista()...)
	var tutti enrich.Insieme
	for _, f := range ing.Findings {
		tutti.Aggiungi(f)
	}
	for _, f := range toccati {
		tutti.Aggiungi(f)
	}
	lista := tutti.Lista()
	if lista == nil {
		lista = []plugincontract.Finding{}
	}
	enrich.Ordina(lista)
	enrich.Ordina(toccati)

	sort.SliceStable(righe, func(i, j int) bool { return fmt.Sprint(righe[i]["asset"]) < fmt.Sprint(righe[j]["asset"]) })
	sommario := map[string]any{
		"assets": len(racc.Asset), "invalid": racc.NonValidi, "skipped": saltati,
		"requests": c.richieste, "rule": regola, "unexpected": len(toccati), "source_ok": completo,
	}
	if len(avvisi) > 0 {
		sommario["warnings"] = avvisi
	}
	dati := map[string]any{enrich.PortaRisultato: righe, enrich.PortaSommario: sommario}
	enrich.Emetti(dati, ing, lista, toccati, true, completo)
	return plugincontract.Output{Data: dati, Render: enrich.Render(righe)}, nil
}
