package main

import (
	"context"
	"fmt"
	"net/netip"

	"go-va-continous-scanner/plugins/cloudranges"
	"go-va-continous-scanner/plugins/enrich"
)

// caricaFontiCloud carica gli elenchi dei provider. Un errore non ferma il
// controllo: torna un indice nullo e un avviso.
func caricaFontiCloud(ctx context.Context, o opzioni) (idx etichettatore, fontiCloud []cloudranges.Fonte, avvisi []string) {
	idx, fonti, err := caricaCloud(ctx, o.offline, o.provider)
	if err != nil {
		return nil, nil, []string{"elenchi cloud non caricati: " + enrich.Tronca(err.Error(), 160)}
	}
	for _, f := range fonti {
		if f.Avviso != "" {
			avvisi = append(avvisi, f.Avviso)
		}
	}
	return idx, fonti, avvisi
}

// etichettaDi da' la prima etichetta cloud di un IP, o nil.
func etichettaDi(idx etichettatore, ip netip.Addr) *cloudranges.Etichetta {
	if idx == nil {
		return nil
	}
	if e := idx.Cerca(ip); len(e) > 0 {
		return &e[0]
	}
	return nil
}

// annotaRDAP mette su ogni prefisso l'etichetta cloud e, per i prefissi
// pubblici entro max_rdap, il blocco registrato. Torna gli avvisi raccolti.
func annotaRDAP(ctx context.Context, o opzioni, prefissi []*prefisso, idx etichettatore, rd *clientRDAP) (avvisi []string) {
	chiesteRDAP, oltreRDAP := 0, 0
	for _, p := range prefissi {
		p.Cloud = etichettaDi(idx, p.Pref.Addr())
		if !o.rdap || !enrich.Pubblico(p.Pref.Addr()) {
			continue
		}
		if chiesteRDAP >= o.maxRDAP {
			oltreRDAP++
			continue
		}
		chiesteRDAP++
		b, err := rd.blocco(ctx, p.Pref)
		if err != nil {
			avvisi = append(avvisi, p.Pref.String()+": RDAP "+err.Error())
			continue
		}
		p.RDAP = b
	}
	if oltreRDAP > 0 {
		avvisi = append(avvisi, fmt.Sprintf("%d prefissi senza RDAP oltre max_rdap (%d)", oltreRDAP, o.maxRDAP))
	}
	return avvisi
}
