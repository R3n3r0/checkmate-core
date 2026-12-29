package main

import (
	"encoding/json"
	"go-va-continous-scanner/plugincontract"
	"strings"
)

// ---------------------------------------------------------------------------
// Esito

type esito struct {
	c *crawler
}

func (e *esito) output(itera bool, segreti ...string) plugincontract.Output {
	c := e.c
	pagine := make([]any, 0, len(c.pagine))
	righe := make([]map[string]any, 0, len(c.pagine))
	items := make([]any, 0, len(c.pagine))
	inItems := map[string]bool{}
	riuscite := 0
	for _, p := range c.pagine {
		m := comeMappa(p)
		pagine = append(pagine, m)
		righe = append(righe, map[string]any{
			"url": p.URL, "status": p.Status, "depth": p.Profondita, "title": p.Titolo,
			"template": p.Modello, "source": p.Fonte,
		})
		// A valle vanno solo le pagine con risposta 2xx: un 404 o un redirect
		// non e' una pagina da analizzare.
		if p.Errore == "" && p.Status >= 200 && p.Status < 300 {
			riuscite++
			u := p.URL
			if p.Finale != "" {
				u = p.Finale
			}
			if !inItems[u] {
				inItems[u] = true
				items = append(items, u)
			}
		}
	}
	script := make([]any, 0, len(c.script))
	for _, s := range c.script {
		script = append(script, s)
	}
	form := make([]any, 0, len(c.form))
	for _, f := range c.form {
		form = append(form, comeMappa(f))
	}
	endpoint := make([]any, 0, len(c.endpoint))
	for _, ep := range c.endpoint {
		endpoint = append(endpoint, comeMappa(ep))
	}
	hosts := make([]any, 0, len(c.hostEst))
	for _, h := range c.hostEst {
		hosts = append(hosts, h)
	}
	saltati := map[string]any{}
	for k, v := range c.saltati {
		saltati[k] = v
	}
	avvisi := append([]string{}, c.avvisi...)
	if c.fermo != "" {
		avvisi = append(avvisi, "visita interrotta: "+c.fermo)
	}
	for i, a := range avvisi {
		avvisi[i] = oscuraTesto(a, segreti...)
	}
	res := map[string]any{
		"url": c.o.Base.String(), "pages": len(c.pagine), "pages_ok": riuscite, "requests": c.richieste,
		"blocked_requests": c.bloccate, "scripts": len(c.script), "forms": len(c.form),
		"endpoints": len(c.endpoint), "external_hosts": len(c.hostEst), "templates": len(c.modelli),
		"human_interaction": len(c.interazioni), "skipped": saltati, "warnings": avvisi, "netguard_proxy": true,
	}
	if c.fermo != "" {
		res["stopped"] = oscuraTesto(c.fermo, segreti...)
	}
	render, _ := json.Marshal(map[string]any{"rows": righe, "warnings": avvisi})
	out := plugincontract.Output{
		Data: map[string]any{
			"pages": pagine, "scripts": script, "forms": form, "endpoints": endpoint,
			"hosts": hosts, "count": len(c.pagine), "result": res,
			// L'unico finding: l'alert «serve interazione umana» (login.go). Il
			// layer di conoscenza lo ingerisce dal flow da questa porta.
			plugincontract.FindingsPort: plugincontract.FindingsData(c.interazioni),
		},
		Render: render,
	}
	if itera {
		out.Items, out.ItemsPort = items, portaPagina
	}
	return out
}

// comeMappa porta una struct nella forma generica dei dati fra nodi.
func comeMappa(v any) map[string]any {
	b, _ := json.Marshal(v)
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	return m
}

func contiene(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

// spiegaErrore traduce gli errori di rete di Chromium che contano.
func spiegaErrore(e string) string {
	switch {
	case strings.Contains(e, "ERR_TUNNEL_CONNECTION_FAILED"), strings.Contains(e, "ERR_PROXY_CONNECTION_FAILED"):
		return e + ": il proxy netguard ha rifiutato la destinazione o non la raggiunge (il motivo è nel log dello scanner)"
	case strings.Contains(e, "ERR_PROXY_AUTH"):
		return e + ": credenziale del proxy netguard rifiutata"
	case strings.Contains(e, "ERR_CERT"):
		return e + ": certificato non valido (ignore_tls_errors per visitarla comunque)"
	case strings.Contains(e, "ERR_BLOCKED_BY_CLIENT"):
		return e + ": richiesta bloccata dal plugin"
	case strings.Contains(e, "ERR_NAME_NOT_RESOLVED"):
		return e + ": nome non risolto (Chromium non risolve: il nome esce via proxy, che però non lo ha raggiunto)"
	}
	return e
}
