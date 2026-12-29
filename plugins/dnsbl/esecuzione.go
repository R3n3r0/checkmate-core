package main

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"sync"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/enrich"
)

// lavoro e' una query da fare.
type lavoro struct {
	asset enrich.Asset
	ip    string // l'IP interrogato, vuoto per i domini
	nome  string // nome DNS da risolvere
	zona  string
	esito Esito
}

func (dnsbl) Execute(ctx context.Context, in plugincontract.Input) (plugincontract.Output, error) {
	o, err := leggiConfig(in.Config)
	if err != nil {
		return plugincontract.Output{}, err
	}
	ing, err := enrich.LeggiFindings(in.Data)
	if err != nil {
		return plugincontract.Output{}, err
	}
	_, assetPresenti := in.Data[enrich.PortaAsset]
	assetPresenti = assetPresenti && in.Data[enrich.PortaAsset] != nil
	racc, err := enrich.RaccogliAsset(in.Data, ing.Findings, o.maxAsset)
	if err != nil {
		return plugincontract.Output{}, err
	}
	if !ing.Presente && !assetPresenti {
		return plugincontract.Output{}, fmt.Errorf("nessun asset in ingresso: collega la porta assets o findings")
	}
	ctx, cancel := context.WithTimeout(ctx, o.timeout)
	defer cancel()
	r := nuovoRisolutore(o.queryTimeout)

	completo := true
	var avvisi []string
	var saltati []string

	// I nomi da risolvere, se richiesto.
	ipDiNome := map[string][]netip.Addr{}
	if o.risolvi && len(o.listeIP) > 0 {
		for _, a := range racc.Asset {
			if !a.Dominio() {
				continue
			}
			ips, err := enrich.RisolviIP(ctx, r, a.Nome, o.queryTimeout, maxIPPerNome)
			if err != nil {
				completo = false
				avvisi = append(avvisi, fmt.Sprintf("%s: risoluzione fallita (%s)", a.Nome, enrich.ErroreDNS(err)))
				continue
			}
			ipDiNome[a.Nome] = ips
		}
	}

	var lavori []*lavoro
	for _, a := range racc.Asset {
		var ips []netip.Addr
		if a.Dominio() {
			for _, z := range o.listeDominio {
				lavori = append(lavori, &lavoro{asset: a, nome: a.Nome + "." + z, zona: z})
			}
			ips = ipDiNome[a.Nome]
		} else {
			ips = []netip.Addr{a.IP}
		}
		for _, ip := range ips {
			if !enrich.Pubblico(ip) {
				saltati = append(saltati, ip.String()+": indirizzo non pubblico")
				continue
			}
			for _, z := range o.listeIP {
				lavori = append(lavori, &lavoro{asset: a, ip: ip.String(), nome: NomeQuery(ip, z), zona: z})
			}
		}
	}

	eseguiLavori(ctx, r, lavori, o)

	// Finding: uno per asset e lista; piu' IP di un nome nello stesso.
	var propri enrich.Insieme
	righe := []map[string]any{}
	conteggi := map[string]int{}
	for _, l := range lavori {
		conteggi[l.esito.Stato]++
		riga := map[string]any{
			"asset": l.asset.Nome, "query": l.ip, "list": l.zona, "status": l.esito.Stato,
			"codes": strings.Join(l.esito.Codici, ", "), "severity": "",
		}
		if l.ip == "" {
			riga["query"] = l.asset.Nome
		}
		switch l.esito.Stato {
		case "refused", "error":
			completo = false
			riga["error"] = l.esito.Errore
		case "listed":
			riga["severity"] = string(l.esito.Gravita)
			riga["meaning"] = strings.Join(l.esito.Signif, "; ")
			f := finding(l)
			if i := propri.Trova(f); i >= 0 {
				// Un altro IP dello stesso nome nella stessa lista.
				g := propri.Elemento(i)
				if ips, ok := g.Evidence["ips"].([]string); ok && l.ip != "" {
					g.Evidence["ips"] = append(ips, l.ip)
				}
				if cs, ok := g.Evidence["codes"].([]string); ok {
					for _, c := range l.esito.Codici {
						if !contiene(cs, c) {
							cs = append(cs, c)
						}
					}
					g.Evidence["codes"] = cs
				}
			}
			propri.Aggiungi(f)
		}
		righe = append(righe, riga)
	}
	if conteggi["refused"] > 0 {
		avvisi = append(avvisi, "una o piu' liste hanno rifiutato le query (per Spamhaus: resolver pubblico o limite superato): usare un resolver proprio o una chiave DQS, oppure togliere la lista")
	}
	if ctx.Err() != nil {
		completo = false
		avvisi = append(avvisi, "tempo esaurito")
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

	sommario := map[string]any{
		"assets": len(racc.Asset), "invalid": racc.NonValidi, "skipped": saltati,
		"queries": len(lavori), "listed": conteggi["listed"], "not_listed": conteggi["not-listed"],
		"refused": conteggi["refused"], "errors": conteggi["error"],
		"ip_lists": o.listeIP, "domain_lists": o.listeDominio, "source_ok": completo,
	}
	if len(avvisi) > 0 {
		sommario["warnings"] = avvisi
	}
	dati := map[string]any{enrich.PortaRisultato: righe, enrich.PortaSommario: sommario}
	enrich.Emetti(dati, ing, lista, toccati, true, completo)
	return plugincontract.Output{Data: dati, Render: enrich.Render(righe)}, nil
}

func eseguiLavori(ctx context.Context, r Risolutore, lavori []*lavoro, o opzioni) {
	sem := make(chan struct{}, o.parall)
	var wg sync.WaitGroup
	for _, l := range lavori {
		if ctx.Err() != nil {
			l.esito = Esito{Stato: "error", Errore: "tempo esaurito"}
			continue
		}
		sem <- struct{}{}
		wg.Add(1)
		go func(l *lavoro) {
			defer wg.Done()
			defer func() { <-sem }()
			l.esito = Interroga(ctx, r, l.nome, l.zona, o.queryTimeout)
		}(l)
	}
	wg.Wait()
}
