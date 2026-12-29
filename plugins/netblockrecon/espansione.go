package main

import (
	"context"

	"go-va-continous-scanner/plugins/enrich"
)

// espandiSemi trasforma i semi in prefissi, deduplicando per seme|prefisso e
// rispettando max_prefixes. Restituisce le righe di riepilogo dei semi, i
// suggerimenti org, i prefissi, gli avvisi, i messaggi di incompletezza (nello
// stesso ordine in cui l'originale li emetteva) e il numero di prefissi oltre
// soglia.
func espandiSemi(ctx context.Context, o opzioni, ripe *clientRIPE) (semiRes, suggerimenti []map[string]any, prefissi []*prefisso, avvisi, incompletiSemi []string, oltre int) {
	visti := map[string]bool{}
	aggiungi := func(p *prefisso) {
		k := p.Seme + "|" + p.Pref.String()
		if visti[k] {
			return
		}
		visti[k] = true
		if len(prefissi) >= o.maxPrefissi {
			oltre++
			return
		}
		prefissi = append(prefissi, p)
	}
	semiRes = make([]map[string]any, 0, len(o.semi))
	for _, s := range o.semi {
		r := map[string]any{"seed": s.Testo, "type": s.Tipo}
		semiRes = append(semiRes, r)
		switch s.Tipo {
		case semeOrg:
			sug, avv, salta := espandiOrg(ctx, ripe, s, r)
			avvisi = append(avvisi, avv...)
			suggerimenti = append(suggerimenti, sug...)
			if salta {
				continue
			}
		case semeASN:
			ps, avv, inc, salta := espandiASN(ctx, ripe, o, s, r)
			avvisi = append(avvisi, avv...)
			for _, p := range ps {
				aggiungi(p)
			}
			if inc != "" {
				incompletiSemi = append(incompletiSemi, inc)
			}
			if salta {
				continue
			}
		case semeCIDR, semeIP:
			p, avv := espandiCIDR(ctx, ripe, s)
			avvisi = append(avvisi, avv...)
			r["prefixes"] = 1
			aggiungi(p)
		}
		if ctx.Err() != nil {
			break
		}
	}
	return
}

// espandiOrg chiede i suggerimenti per un seme org. In caso di errore i
// suggerimenti non producono asset: il controllo resta valido ma il seme e'
// saltato (salta).
func espandiOrg(ctx context.Context, ripe *clientRIPE, s seme, r map[string]any) (sug []map[string]any, avvisi []string, salta bool) {
	sug, err := ripe.suggerisci(ctx, s.Ricerca)
	if err != nil {
		r["error"] = err.Error()
		return nil, []string{s.Testo + ": " + err.Error()}, true
	}
	r["suggestions"] = len(sug)
	return sug, nil, false
}

// espandiASN legge intestatario e prefissi annunciati di un ASN. Un errore sui
// prefissi rende incompleto il controllo (incompletoMsg) e salta il seme.
func espandiASN(ctx context.Context, ripe *clientRIPE, o opzioni, s seme, r map[string]any) (ps []*prefisso, avvisi []string, incompletoMsg string, salta bool) {
	holder, err := ripe.holder(ctx, s.ASN)
	if err != nil {
		avvisi = append(avvisi, s.Testo+": intestatario non letto ("+err.Error()+")")
	}
	r["holder"] = holder
	annunciati, err := ripe.annunciati(ctx, s.ASN)
	if err != nil {
		r["error"] = err.Error()
		return nil, avvisi, s.Testo + ": " + err.Error(), true
	}
	for _, p := range annunciati {
		if p.Addr().Is6() && !o.ipv6 {
			continue
		}
		ps = append(ps, &prefisso{Seme: s.Testo, Pref: p, Fonte: "announced", ASN: []int64{s.ASN}, Holder: holder})
	}
	r["prefixes"] = len(ps)
	if len(annunciati) == 0 {
		avvisi = append(avvisi, s.Testo+": nessun prefisso annunciato")
	}
	return ps, avvisi, "", false
}

// espandiCIDR costruisce il prefisso di un seme cidr o ip. L'ASN di un CIDR
// noto e' un'etichetta: senza, il controllo resta valido.
func espandiCIDR(ctx context.Context, ripe *clientRIPE, s seme) (p *prefisso, avvisi []string) {
	p = &prefisso{Seme: s.Testo, Pref: s.Pref, Fonte: "seed"}
	if enrich.Pubblico(s.Pref.Addr()) {
		asn, holder, err := ripe.rete(ctx, s.Pref.Addr())
		if err != nil {
			avvisi = append(avvisi, s.Testo+": ASN non letto ("+err.Error()+")")
		}
		p.ASN, p.Holder = asn, holder
	}
	return p, avvisi
}
