package main

import (
	"fmt"
	"net/netip"
	"sort"

	"go-va-continous-scanner/plugincontract"
)

func (a *audit) verificaDelega(ns []*nameserver, racc *raccolta) {
	rif := "https://www.rfc-editor.org/rfc/rfc2182"
	nomi := make([]string, 0, len(ns))
	for _, n := range ns {
		nomi = append(nomi, n.Nome)
	}
	for _, n := range ns {
		if n.Stato == "authoritative" {
			racc.ok("lame/"+n.Nome, "risponde con autorita'")
			continue
		}
		sev := plugincontract.SeverityMedium
		racc.problema(a.nuovo("lame/"+n.Nome, sev, "Nameserver "+n.Nome+" delegato ma non autoritativo",
			"Il nameserver e' elencato fra gli NS della zona ma non risponde con autorita' per essa (lame delegation): i resolver perdono tempo, e se il nome del server scade o passa ad altri la zona puo' essere dirottata. Correggere la delega presso il registrar o configurare la zona sul server.",
			map[string]any{"nameserver": n.Nome, "addresses": n.Indirizzi, "status": n.Stato, "reason": n.Motivo}, rif))
	}

	if len(ns) == 1 {
		racc.problema(a.nuovo("single-ns", plugincontract.SeverityLow, "Un solo nameserver autoritativo",
			"Con un solo nameserver un guasto o un attacco rende irraggiungibile l'intero dominio. RFC 2182 raccomanda almeno due nameserver, in reti e luoghi diversi.",
			map[string]any{"nameservers": nomi}, rif))
	} else {
		racc.ok("single-ns", fmt.Sprintf("%d nameserver", len(ns)))
	}

	// Rete comune: /24 per IPv4, /48 per IPv6. Non si consulta l'ASN: due
	// /24 diversi possono essere dello stesso operatore.
	reti := map[netip.Prefix]bool{}
	for _, n := range ns {
		for _, s := range n.Indirizzi {
			ip, err := netip.ParseAddr(s)
			if err != nil {
				continue
			}
			bit := 24
			if ip.Is6() {
				bit = 48
			}
			p, _ := ip.Prefix(bit)
			reti[p] = true
		}
	}
	elenco := make([]string, 0, len(reti))
	for p := range reti {
		elenco = append(elenco, p.String())
	}
	sort.Strings(elenco)
	switch {
	case len(ns) < 2 || len(reti) == 0:
		// Con un solo nameserver vale gia' single-ns.
	case len(reti) == 1:
		racc.problema(a.nuovo("ns-same-network", plugincontract.SeverityLow, "Tutti i nameserver nella stessa rete",
			"Gli indirizzi di tutti i nameserver cadono nella stessa /24 (o /48 IPv6): un guasto di quella rete o del suo instradamento li spegne insieme. Aggiungere un nameserver in una rete diversa, meglio di un altro operatore.",
			map[string]any{"nameservers": nomi, "networks": elenco}, rif))
	default:
		racc.ok("ns-same-network", fmt.Sprintf("%d reti diverse", len(reti)))
	}
}
