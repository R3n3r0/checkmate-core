// mdreport (markdown-report) trasforma una lista di finding in un report di
// testo, Markdown o testo semplice: un riepilogo per gravita', i finding piu'
// gravi e il dettaglio raggruppato per asset. Il testo va a notify, a una
// email o a un LLM, e la console lo mostra cosi' com'e'.
//
// I campi dei finding vengono da cio' che si e' scansionato (banner, header,
// nomi di certificati): non sono fidati. In Markdown ogni campo passa da un
// escape che toglie formattazione, link, immagini e HTML; nel testo semplice
// si tolgono i caratteri di controllo.
//
// Il nodo non emette un'uscita "findings": la ripeterebbe soltanto, e l'host
// considererebbe questo nodo proprietario di quei finding.
package main

import (
	"context"
	"encoding/json"
	"fmt"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugincontract/serve"
	"go-va-continous-scanner/plugins/consegna"
	"go-va-continous-scanner/plugins/xform"
)

type mdreport struct{}

func (mdreport) Execute(ctx context.Context, in plugincontract.Input) (plugincontract.Output, error) {
	cfg, err := leggiConfig(in.Config)
	if err != nil {
		return plugincontract.Output{}, err
	}
	soglia, err := consegna.Soglia(cfg.Soglia, plugincontract.SeverityInfo)
	if err != nil {
		return plugincontract.Output{}, err
	}
	grezzo, ok := xform.SoloValore(in.Data, "findings")
	if !ok {
		return plugincontract.Output{}, fmt.Errorf("nessun finding in ingresso: collega la porta findings")
	}
	ing, err := consegna.Decodifica(grezzo)
	if err != nil {
		return plugincontract.Output{}, err
	}
	if err := ctx.Err(); err != nil {
		return plugincontract.Output{}, err
	}
	voci, sotto := consegna.FiltraSoglia(ing.Voci, soglia)

	r := componi(cfg, soglia, voci)
	conteggi := map[string]any{}
	for _, s := range ordineGravita {
		conteggi[string(s)] = contaGravita(voci, s)
	}
	sommario := map[string]any{
		"total":           len(voci),
		"by_severity":     conteggi,
		"assets":          len(raggruppa(voci)),
		"below_threshold": sotto,
		"discarded":       ing.Scartati,
		"duplicates":      ing.Doppioni,
		"overflow":        ing.Oltre,
		"format":          cfg.Formato,
	}
	render, _ := json.Marshal(map[string]any{"text": r})
	return plugincontract.Output{
		Data:   map[string]any{"report": r, "summary": sommario},
		Render: render,
	}, nil
}

func main() { serve.Serve(mdreport{}) }
