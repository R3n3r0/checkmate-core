package main

import (
	"encoding/json"

	"go-va-continous-scanner/plugincontract"
)

type esito struct {
	c *crawler
}

func (c *crawler) esito() *esito { return &esito{c: c} }

func (e *esito) output(itera bool) plugincontract.Output {
	c := e.c
	pagine := make([]any, 0, len(c.pagine))
	righe := make([]map[string]any, 0, len(c.pagine))
	items := make([]any, 0, len(c.pagine))
	// Due URL che portano alla stessa pagina (un redirect e la pagina
	// stessa) sono un solo giro a valle, con la URL di arrivo.
	inItems := map[string]bool{}
	riuscite := 0
	for _, p := range c.pagine {
		m := comeMappa(p)
		pagine = append(pagine, m)
		righe = append(righe, map[string]any{
			"url": p.URL, "status": p.Status, "depth": p.Profondita, "title": p.Titolo,
			"template": p.Modello, "source": p.Fonte,
		})
		// A valle vanno solo le pagine HTML con risposta 2xx: un 404 o un
		// redirect non e' una pagina da analizzare.
		if p.Errore == "" && p.Status >= 200 && p.Status < 300 && tipoHTML(p.Tipo) {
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
	saltati := map[string]any{}
	for k, v := range c.saltati {
		saltati[k] = v
	}
	avvisi := append([]string{}, c.avvisi...)
	if c.fermo != "" {
		avvisi = append(avvisi, "visita interrotta: "+c.fermo)
	}
	res := map[string]any{
		"url": c.o.Base.String(), "pages": len(c.pagine), "pages_ok": riuscite, "requests": c.richieste,
		"scripts": len(c.script), "forms": len(c.form), "endpoints": len(c.endpoint),
		"templates": len(c.modelli), "skipped": saltati, "external_links": c.esterni, "warnings": avvisi,
	}
	if c.fermo != "" {
		res["stopped"] = c.fermo
	}
	render, _ := json.Marshal(map[string]any{"rows": righe, "warnings": avvisi})
	out := plugincontract.Output{
		Data: map[string]any{
			"pages": pagine, "scripts": script, "forms": form, "endpoints": endpoint,
			"count": len(c.pagine), "result": res,
		},
		Render: render,
	}
	// La porta responses c'e' solo se accesa: i workflow che non la usano non
	// vedono payload in piu'.
	if c.o.EmettiRisposte {
		risposte := make([]any, 0, len(c.risposte))
		for _, rc := range c.risposte {
			risposte = append(risposte, comeMappa(rc))
		}
		out.Data[portaRisposte] = risposte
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
