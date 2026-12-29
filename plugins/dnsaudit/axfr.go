package main

import (
	"context"

	"github.com/miekg/dns"

	"go-va-continous-scanner/plugincontract"
)

func (a *audit) verificaAXFR(ctx context.Context, ns []*nameserver, res map[string]any, racc *raccolta) {
	esiti := []map[string]any{}
	for _, n := range ns {
		if ctx.Err() != nil {
			return
		}
		es, err := a.ns.Trasferisci(ctx, dns.Fqdn(a.dominio), n.buono, a.opz.maxAXFR)
		riga := map[string]any{"nameserver": n.Nome, "server": n.buono, "allowed": es.Ammesso}
		esiti = append(esiti, riga)
		if !es.Ammesso {
			// Una connessione TCP rifiutata o chiusa e' un trasferimento negato:
			// e' il risultato che si vuole, non un errore della verifica.
			motivo := "rifiutato"
			switch {
			case es.Rcode != "":
				motivo = "rifiutato (" + es.Rcode + ")"
			case err != nil:
				motivo = "nessun trasferimento: " + pulisci(err)
			}
			riga["reason"] = motivo
			racc.ok("axfr/"+n.Nome, motivo)
			continue
		}
		riga["records"], riga["truncated"], riga["sample"] = es.Record, es.Troncato, es.Campioni
		ev := map[string]any{"nameserver": n.Nome, "records": es.Record, "truncated": es.Troncato, "sample_names": es.Campioni}
		racc.problema(a.nuovo("axfr/"+n.Nome, plugincontract.SeverityHigh, "Trasferimento di zona (AXFR) concesso da "+n.Nome,
			"Il nameserver consegna l'intera zona a chiunque la chieda: tutti i nomi, anche quelli interni o non pubblicizzati, diventano noti a un attaccante. Limitare AXFR agli indirizzi dei secondari (allow-transfer) e autenticarlo con TSIG.",
			ev, "https://www.rfc-editor.org/rfc/rfc5936#section-6"))
	}
	res["axfr"] = esiti
}

func (a *audit) verificaRicorsione(ctx context.Context, ns []*nameserver, res map[string]any, racc *raccolta) {
	esiti := []map[string]any{}
	for _, n := range ns {
		if ctx.Err() != nil {
			return
		}
		q := new(dns.Msg)
		q.SetQuestion(dns.Fqdn(a.opz.sonda), dns.TypeA)
		q.RecursionDesired = true
		r, err := a.ns.Interroga(ctx, q, n.buono)
		aperto := err == nil && r.RecursionAvailable && r.Rcode == dns.RcodeSuccess && len(r.Answer) > 0
		esiti = append(esiti, map[string]any{"nameserver": n.Nome, "server": n.buono, "open": aperto})
		if !aperto {
			racc.ok("open-resolver/"+n.Nome, "non risolve nomi di altre zone")
			continue
		}
		racc.problema(a.nuovo("open-resolver/"+n.Nome, plugincontract.SeverityMedium, "Il nameserver "+n.Nome+" fa da resolver ricorsivo aperto",
			"Il nameserver autoritativo risolve per chiunque anche nomi di altre zone: puo' essere usato per attacchi di amplificazione DNS ed e' esposto al cache poisoning. Disattivare la ricorsione sul server autoritativo (recursion no) o limitarla ai client interni.",
			map[string]any{"nameserver": n.Nome, "probe_name": a.opz.sonda, "answers": len(r.Answer)},
			"https://www.rfc-editor.org/rfc/rfc5358"))
	}
	res["open_resolver"] = esiti
}
