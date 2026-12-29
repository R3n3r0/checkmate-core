package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"strings"

	"github.com/miekg/dns"

	"go-va-continous-scanner/plugincontract"
)

func (a *audit) verificaWildcard(ctx context.Context, n *nameserver, res map[string]any, racc *raccolta) {
	var b [8]byte
	_, _ = rand.Read(b[:])
	nome := "checkmate-" + hex.EncodeToString(b[:]) + "." + a.dominio
	r, err := a.autoritativa(ctx, n.buono, nome, dns.TypeA, false)
	if err != nil {
		racc.fallito("wildcard", err)
		return
	}
	var risposte []string
	for _, rr := range r.Answer {
		switch rr.Header().Rrtype {
		case dns.TypeA, dns.TypeAAAA, dns.TypeCNAME:
			if len(risposte) < 5 {
				risposte = append(risposte, tronca(strings.TrimPrefix(rr.String(), rr.Header().String()), 200))
			}
		}
	}
	jolly := r.Rcode == dns.RcodeSuccess && len(risposte) > 0
	res["wildcard"] = jolly
	if !jolly {
		racc.ok("wildcard", "un nome inesistente non risolve")
		return
	}
	racc.problema(a.nuovo("wildcard", plugincontract.SeverityInfo, "Record wildcard nella zona",
		"Un nome inventato sotto il dominio risolve: la zona ha un record *. Qualunque refuso o sottodominio dimenticato porta al server del wildcard, l'enumerazione dei sottodomini non e' affidabile e un wildcard verso un servizio esterno abbandonato permette il takeover di nomi arbitrari. Verificare che sia voluto.",
		map[string]any{"probe": nome, "answers": risposte}))
}
