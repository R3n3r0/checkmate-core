package main

import (
	"context"
	"fmt"
	"regexp"
	"strings"

	"go-va-continous-scanner/plugincontract"
)

var termineAll = regexp.MustCompile(`^[+\-~?]?all$`)

func verificaSPF(ctx context.Context, r risolutore, dominio string, res map[string]any, racc *raccolta, nuovo costruttore) {
	txt, err := r.LookupTXT(ctx, dominio)
	if err != nil && !nonTrovato(err) {
		racc.fallito("spf", err)
		return
	}
	spf := recordConPrefisso(txt, "v=spf1")
	res["spf"] = troncaTutti(spf)
	rif := "https://www.rfc-editor.org/rfc/rfc7208"
	switch len(spf) {
	case 0:
		racc.problema(nuovo("spf", plugincontract.SeverityMedium, "Record SPF assente",
			"Senza SPF chiunque puo' inviare posta a nome del dominio senza che il destinatario possa accorgersene. Pubblicare un record v=spf1 ... -all (v=spf1 -all se il dominio non invia posta).",
			nil, rif))
		return
	case 1:
		racc.ok("spf", tronca(spf[0], 200))
	default:
		racc.problema(nuovo("spf", plugincontract.SeverityMedium, fmt.Sprintf("%d record SPF: ne e' ammesso uno solo", len(spf)),
			"Con piu' record v=spf1 la valutazione da' permerror e l'SPF viene ignorato. Unirli in un solo record.",
			map[string]any{"records": troncaTutti(spf)}, rif))
		return
	}
	record := spf[0]

	// Qualificatore di all.
	termini := strings.Fields(record)[1:]
	all, redirect := "", ""
	for _, t := range termini {
		l := strings.ToLower(t)
		if termineAll.MatchString(l) {
			all = l
		}
		if strings.HasPrefix(l, "redirect=") {
			redirect = strings.TrimPrefix(l, "redirect=")
		}
	}
	res["spf_all"] = all
	ev := map[string]any{"record": tronca(record, maxValore)}
	switch all {
	case "-all", "~all":
		racc.ok("spf-all", all)
	case "+all", "all":
		racc.problema(nuovo("spf-all", plugincontract.SeverityHigh, "SPF con +all: qualunque server e' autorizzato",
			"+all autorizza a inviare per il dominio qualunque indirizzo di Internet: l'SPF non protegge da nulla. Terminare il record con -all o ~all.", ev, rif))
	case "?all":
		racc.problema(nuovo("spf-all", plugincontract.SeverityMedium, "SPF con ?all (neutral)",
			"?all non dice nulla sui server non elencati: i destinatari non possono scartare la posta contraffatta. Usare -all o ~all.", ev, rif))
	default:
		if redirect != "" {
			racc.ok("spf-all", "delegato con redirect="+redirect)
		} else {
			racc.problema(nuovo("spf-all", plugincontract.SeverityMedium, "SPF senza meccanismo all",
				"Senza all finale il risultato per i server non elencati e' neutral. Terminare il record con -all o ~all.", ev, rif))
		}
	}

	// Lookup DNS. Il conteggio e' approssimato, vedi contaLookup.
	query := 0
	n, note := contaLookup(ctx, r, record, 0, map[string]bool{dominio: true}, &query)
	res["spf_lookups"] = n
	evL := map[string]any{"lookups": n, "approximate": true, "record": tronca(record, maxValore)}
	if len(note) > 0 {
		evL["notes"] = note
	}
	if n > maxLookupSPF {
		racc.problema(nuovo("spf-lookups", plugincontract.SeverityMedium,
			fmt.Sprintf("SPF richiede piu' di %d lookup DNS (circa %d)", maxLookupSPF, n),
			"Oltre 10 lookup (include, a, mx, ptr, exists, redirect) la valutazione da' permerror e l'SPF viene ignorato. Ridurre gli include o appiattirli in indirizzi ip4/ip6.",
			evL, rif))
	} else {
		racc.ok("spf-lookups", fmt.Sprintf("circa %d lookup", n))
	}
}

// contaLookup stima i lookup DNS che costa la valutazione di un record SPF:
// include, a, mx, ptr, exists e redirect valgono uno ciascuno, e include e
// redirect si seguono ricorsivamente.
//
// E' un'approssimazione: le macro (%{...}) non si espandono, i lookup
// "vuoti" (RFC 7208, 4.6.4) non si contano, un include che non risolve si
// conta ma non si segue, e oltre maxQuerySPF query il conteggio si ferma —
// a quel punto il limite di 10 e' comunque superato o quasi.
func contaLookup(ctx context.Context, r risolutore, record string, profondita int, visti map[string]bool, query *int) (int, []string) {
	n := 0
	var note []string
	for _, t := range strings.Fields(record)[1:] {
		l := strings.ToLower(strings.TrimLeft(t, "+-~?"))
		var bersaglio string
		switch {
		case strings.HasPrefix(l, "include:"):
			bersaglio = strings.TrimPrefix(l, "include:")
		case strings.HasPrefix(l, "redirect="):
			bersaglio = strings.TrimPrefix(l, "redirect=")
		case l == "a" || l == "mx" || l == "ptr" ||
			strings.HasPrefix(l, "a:") || strings.HasPrefix(l, "a/") ||
			strings.HasPrefix(l, "mx:") || strings.HasPrefix(l, "mx/") ||
			strings.HasPrefix(l, "ptr:") || strings.HasPrefix(l, "exists:"):
			n++
			continue
		default:
			continue
		}
		n++
		if n > maxLookupSPF {
			return n, note
		}
		switch {
		case strings.Contains(bersaglio, "%{"):
			note = append(note, "macro non espansa: "+tronca(bersaglio, 100))
			continue
		case visti[bersaglio]:
			note = append(note, "ciclo su "+tronca(bersaglio, 100))
			continue
		case profondita >= maxLookupSPF || *query >= maxQuerySPF:
			note = append(note, "conteggio interrotto: troppe query")
			continue
		}
		visti[bersaglio] = true
		*query++
		txt, err := r.LookupTXT(ctx, bersaglio)
		figli := recordConPrefisso(txt, "v=spf1")
		if err != nil || len(figli) != 1 {
			note = append(note, "record SPF non trovato per "+tronca(bersaglio, 100))
			continue
		}
		m, sotto := contaLookup(ctx, r, figli[0], profondita+1, visti, query)
		n += m
		note = append(note, sotto...)
		if n > maxLookupSPF {
			return n, note
		}
	}
	return n, note
}
