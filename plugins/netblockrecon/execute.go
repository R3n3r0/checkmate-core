package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"sort"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/enrich"
)

func (netblockrecon) Execute(ctx context.Context, in plugincontract.Input) (plugincontract.Output, error) {
	cfg, o, err := leggiConfig(in.Config)
	if err != nil {
		return plugincontract.Output{}, err
	}
	var avvisi []string
	if len(o.semi) == 0 {
		s, avv, err := semiDaIngresso(cfg, in.Data)
		if err != nil {
			return plugincontract.Output{}, err
		}
		o.semi, avvisi = s, avv
	}
	resolver := o.resolver
	if o.ptr && resolver == "" {
		if resolver = nameserverDiSistema(resolvConf); resolver == "" {
			return plugincontract.Output{}, fmt.Errorf("nessun resolver di sistema trovato per i PTR: indica resolver o disattiva ptr")
		}
	}
	baseRIPE, err := enrich.BaseURL(EnvURLRIPEstat, urlRIPEstat)
	if err != nil {
		return plugincontract.Output{}, err
	}
	baseBoot, err := enrich.BaseURL(EnvURLBootstrap, urlBootstrap)
	if err != nil {
		return plugincontract.Output{}, err
	}
	if err := ctx.Err(); err != nil {
		return plugincontract.Output{}, fmt.Errorf("esecuzione annullata: %v", err)
	}
	ctx, cancel := context.WithTimeout(ctx, o.timeout)
	defer cancel()

	completo := true
	var errori []string
	incompleto := func(msg string) {
		completo = false
		if len(errori) < maxErrori {
			errori = append(errori, msg)
		}
	}

	// 1. Semi -> prefissi.
	ripe := &clientRIPE{base: baseRIPE, hc: enrich.Client()}
	semiRes, suggerimenti, prefissi, avvSemi, incompletiSemi, oltrePrefissi := espandiSemi(ctx, o, ripe)
	avvisi = append(avvisi, avvSemi...)
	for _, m := range incompletiSemi {
		incompleto(m)
	}
	if oltrePrefissi > 0 {
		incompleto(fmt.Sprintf("%d prefissi oltre max_prefixes (%d) non letti: alza max_prefixes o togli semi", oltrePrefissi, o.maxPrefissi))
	}

	// 2. Etichette cloud e blocchi RDAP.
	idx, fontiCloud, avvCloud := caricaFontiCloud(ctx, o)
	avvisi = append(avvisi, avvCloud...)
	rd := &clientRDAP{boot: baseBoot, hc: enrich.Client()}
	avvisi = append(avvisi, annotaRDAP(ctx, o, prefissi, idx, rd)...)

	// 3. Indirizzi dei prefissi piccoli.
	indirizzi, snd, incompletiSonda := sondaIndirizzi(ctx, o, resolver, prefissi, idx)
	for _, m := range incompletiSonda {
		incompleto(m)
	}

	// 4. Uscite.
	sondare := o.ptr || o.tls
	inUso, nomi, fs := raccogliUsati(indirizzi)
	righe := componiRighe(prefissi, indirizzi)
	listaNomi, avvNomi := ordinaNomi(nomi)
	if avvNomi != "" {
		avvisi = append(avvisi, avvNomi)
	}
	sort.Slice(inUso, func(i, j int) bool {
		a, _ := netip.ParseAddr(inUso[i])
		b, _ := netip.ParseAddr(inUso[j])
		return a.Less(b)
	})
	enrich.Ordina(fs)

	res := componiResult(semiRes, prefissi, indirizzi, inUso, listaNomi, snd, ripe, rd, avvisi, suggerimenti, fontiCloud, sondare, errori)
	dati := map[string]any{
		"hosts": inUso, "ips": inUso, "names": listaNomi, "prefixes": righe, "result": res,
	}
	if completo && sondare {
		dati[plugincontract.FindingsPort] = plugincontract.FindingsData(fs)
	}
	render := righe
	if len(render) > maxRigheRender {
		render = render[:maxRigheRender]
	}
	rb, _ := json.Marshal(map[string]any{"rows": render, "warnings": nonNil(avvisi)})
	out := plugincontract.Output{Data: dati, Render: rb}
	if o.iterate && len(inUso) > 0 {
		items := make([]any, len(inUso))
		for i, s := range inUso {
			items[i] = s
		}
		out.Items, out.ItemsPort = items, "hosts"
	}
	return out, nil
}
