package main

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"strings"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/netguard"
)

func (e *esame) findings() []plugincontract.Finding {
	fs := []plugincontract.Finding{}
	porta := e.o.Porta
	for _, n := range e.nomi {
		switch n.Stato {
		case "unprotected":
			f := plugincontract.Finding{
				Asset: n.Host, Kind: kindEdge, Key: "no-waf", Severity: plugincontract.SeverityLow,
				Title:  "Nessuna CDN o WAF davanti a " + n.Host,
				Detail: "Il nome risolve su indirizzi che non sono di una CDN o di un WAF noti, e la risposta non ne porta gli header: le richieste arrivano direttamente al server, senza filtri contro attacchi applicativi o DDoS. Se il sito e' pubblico, valutare un WAF davanti all'applicazione.",
				Port:   porta, Protocol: "tcp",
				Evidence: map[string]any{"addresses": n.Indirizzi, "cname": n.CNAME, "server": n.Edge0.Server},
			}
			if f.Normalize() {
				fs = append(fs, f)
			}
		case "protected":
			for _, s := range n.Provider {
				p := providerDi(s.Provider)
				if p == nil || !p.HaIntervalli || len(n.Diretti) == 0 {
					continue
				}
				// Il provider pubblica i suoi intervalli e il nome ha anche
				// indirizzi fuori: un client su due salta l'edge.
				f := plugincontract.Finding{
					Asset: n.Host, Kind: kindEdge, Key: "mixed-edge/" + p.ID, Severity: plugincontract.SeverityMedium,
					Title:  n.Host + " risolve anche fuori da " + p.Nome,
					Detail: "Fra gli indirizzi del nome alcuni sono di " + p.Nome + " e altri no: i client che ricevono gli altri arrivano al server senza passare dall'edge, e chiunque li legge nel DNS ha l'origine. Lasciare nel DNS solo gli indirizzi (o il CNAME) del provider.",
					Port:   porta, Protocol: "tcp",
					Evidence: map[string]any{"provider": p.ID, "edge_addresses": n.Edge, "direct_addresses": n.Diretti, "signals": s.Da},
				}
				if f.Normalize() {
					fs = append(fs, f)
				}
			}
			for _, eo := range n.Origini {
				if eo.Esito != "bypass" {
					continue
				}
				nomiP, waf := []string{}, false
				for _, s := range n.Provider {
					nomiP = append(nomiP, s.Nome)
					waf = waf || s.WAF
				}
				sev := plugincontract.SeverityMedium
				if waf {
					sev = plugincontract.SeverityHigh
				}
				f := plugincontract.Finding{
					Asset: n.Host, Kind: kindEdge, Key: "origin-bypass/" + eo.IP, Severity: sev,
					Title:  "Origine di " + n.Host + " raggiungibile direttamente su " + eo.IP,
					Detail: "Il nome e' dietro " + strings.Join(nomiP, ", ") + ", ma l'indirizzo " + eo.IP + " serve lo stesso sito a chi lo chiama direttamente con il nome nell'SNI e nell'Host: chi lo trova (scansioni di Internet, certificati, storico DNS) salta l'edge e le sue regole. Accettare sull'origine solo le connessioni dagli intervalli del provider (o con mTLS / un header segreto del provider) e chiudere le altre.",
					Port:   porta, Protocol: "tcp",
					Evidence: map[string]any{"ip": eo.IP, "providers": nomiP, "status": eo.Status, "edge_status": n.Edge0.Status,
						"body_match": eo.CorpoUguale, "title_match": eo.TitoloUguale, "location_match": eo.LocUguale,
						"cert_matches_host": eo.CertNome, "spki_match": eo.SPKIUguale},
					References: []string{"https://developers.cloudflare.com/fundamentals/concepts/cloudflare-ip-addresses/", "https://owasp.org/www-project-web-security-testing-guide/"},
				}
				if f.Normalize() {
					fs = append(fs, f)
				}
			}
		}
	}
	return fs
}

func (e *esame) output() plugincontract.Output {
	res := map[string]any{"hosts": e.nomi, "origins": len(e.origini), "probes": e.prove}
	var righe []map[string]any
	riga := func(host, check, target, esito, sev, dett string) {
		if len(righe) < 3000 {
			righe = append(righe, map[string]any{"host": host, "check": check, "target": target, "outcome": esito, "severity": sev, "detail": dett})
		}
	}
	protetti := []any{}
	nonProtetti := []any{}
	for _, n := range e.nomi {
		var ids []string
		waf := false
		for _, s := range n.Provider {
			ids = append(ids, s.Provider)
			waf = waf || s.WAF
			riga(n.Host, "edge", s.Nome, "detected", "", strings.Join(s.Da, ", "))
		}
		switch n.Stato {
		case "protected":
			protetti = append(protetti, map[string]any{"host": n.Host, "providers": ids, "waf": waf})
		case "unprotected":
			nonProtetti = append(nonProtetti, n.Host)
			riga(n.Host, "edge", strings.Join(n.Indirizzi, " "), "none", "", "nessuna CDN o WAF riconosciuti")
		default:
			riga(n.Host, "dns", n.CNAME, n.Stato, "", n.Errore)
		}
		for _, eo := range n.Origini {
			riga(n.Host, "origin", eo.IP, eo.Esito, "", eo.Errore)
		}
	}
	res["protected"], res["unprotected"] = len(protetti), len(nonProtetti)
	if len(e.avvisi) > 0 {
		res["warnings"] = e.avvisi
	}
	dati := map[string]any{"result": res, "protected": protetti}
	if len(nonProtetti) > 0 {
		dati["unprotected"] = nonProtetti
	}
	if e.incompleto != "" {
		res["incomplete"] = e.incompleto + ": findings non emessi, per non risolvere quelli aperti"
	} else {
		fs := e.findings()
		for _, f := range fs {
			riga(f.Asset, f.Kind, f.Key, "found", string(f.Severity), f.Title)
		}
		res["findings"] = len(fs)
		dati[plugincontract.FindingsPort] = plugincontract.FindingsData(fs)
	}
	render, _ := json.Marshal(map[string]any{"rows": righe})
	return plugincontract.Output{Data: dati, Render: render}
}

// pulisci toglie le URL dagli errori e accorcia i blocchi di netguard.
func pulisci(err error) string {
	if err == nil {
		return ""
	}
	err = netguard.SenzaURL(err)
	s := err.Error()
	if i := strings.Index(s, netguard.ErrBloccato.Error()); i >= 0 {
		return s[i:]
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "tempo scaduto"
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return "tempo scaduto"
	}
	return tronca(s, 300)
}

func tronca(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
