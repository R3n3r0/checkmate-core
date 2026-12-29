package main

import (
	"context"
	"fmt"
	"go-va-continous-scanner/plugincontract"
	"strings"

	"github.com/miekg/dns"
)

// Verifica esegue i controlli abilitati. Ritorna sempre un esito.
func Verifica(ctx context.Context, a *audit) (map[string]any, *raccolta) {
	racc := &raccolta{righe: []map[string]any{}, findings: []plugincontract.Finding{}}
	res := map[string]any{"domain": a.dominio}
	defer func() {
		// Un contesto scaduto a meta' fa sembrare "rifiutato" un AXFR o
		// "chiuso" un resolver che non si e' fatto in tempo a interrogare.
		if ctx.Err() != nil && !racc.incompleto {
			racc.fallito("timeout", fmt.Errorf("tempo esaurito prima della fine dei controlli"))
		}
		res["complete"] = !racc.incompleto
		if len(racc.errori) > 0 {
			res["errors"] = racc.errori
		}
		res["findings"] = len(racc.findings)
	}()

	if a.intercettata(ctx, res, racc) {
		return res, racc
	}
	ns, ok := a.nameserver(ctx, res, racc)
	if !ok {
		return res, racc
	}
	if a.opz.controlli["delegation"] {
		a.verificaDelega(ns, racc)
	}
	// I controlli seguenti interrogano solo i nameserver che hanno risposto
	// con autorita'.
	var buoni []*nameserver
	for _, n := range ns {
		if n.buono != "" {
			buoni = append(buoni, n)
		}
	}
	if a.opz.controlli["axfr"] {
		a.verificaAXFR(ctx, buoni, res, racc)
	}
	if a.opz.controlli["open-resolver"] {
		a.verificaRicorsione(ctx, buoni, res, racc)
	}
	if len(buoni) == 0 {
		// Nessuno ha risposto con autorita' ma qualcuno ha risposto: la delega
		// e' rotta (lo dice delegation). Wildcard e DNSSEC non si verificano.
		if a.opz.controlli["wildcard"] || a.opz.controlli["dnssec"] {
			racc.righe = append(racc.righe, map[string]any{"check": "wildcard/dnssec", "ok": false, "severity": "", "detail": "non verificati: nessun nameserver autoritativo"})
		}
		return res, racc
	}
	if a.opz.controlli["wildcard"] {
		a.verificaWildcard(ctx, buoni[0], res, racc)
	}
	if a.opz.controlli["dnssec"] {
		a.verificaDNSSEC(ctx, buoni[0], res, racc)
	}
	return res, racc
}

// sondaIntercettazione e' un indirizzo di TEST-NET-1 (RFC 5737), che non
// esiste su Internet: nessun nameserver vi risponde.
const sondaIntercettazione = "192.0.2.53:53"

// intercettata manda una query senza ricorsione a sondaIntercettazione. Una
// risposta vuol dire che qualcosa sulla rete dello scanner (un router, una
// VPN, un firewall con "DNS proxy") intercetta la porta 53 e risponde al
// posto dei nameserver: lame delegation, AXFR, ricorsione e DNSSEC
// risulterebbero quelli del proxy, non del dominio. Si ferma tutto, con il
// quadro incompleto, cosi' i finding non si emettono.
func (a *audit) intercettata(ctx context.Context, res map[string]any, racc *raccolta) bool {
	r, err := a.autoritativa(ctx, sondaIntercettazione, a.dominio, dns.TypeSOA, false)
	if err != nil || r == nil {
		return false
	}
	res["dns_intercepted"] = true
	racc.fallito("dns-interception", fmt.Errorf("%s, che non esiste, ha risposto %s: la rete dello scanner intercetta il DNS; lancia dns-audit da una rete senza proxy DNS", strings.TrimSuffix(sondaIntercettazione, ":53"), dns.RcodeToString[r.Rcode]))
	return true
}
