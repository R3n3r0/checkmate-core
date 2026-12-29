package main

import (
	"context"
	"encoding/json"
	"fmt"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/consegna"
	"go-va-continous-scanner/plugins/xform"
)

func (githubissue) Execute(ctx context.Context, in plugincontract.Input) (plugincontract.Output, error) {
	imp, err := leggiConfig(in.Config)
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
	voci, sotto := consegna.FiltraSoglia(ing.Voci, imp.soglia)

	ctx, cancel := context.WithTimeout(ctx, imp.timeout)
	defer cancel()

	g, err := nuovoClient(imp)
	if err != nil {
		return plugincontract.Output{}, err
	}
	var esiti []esitoIssue
	scritture := 0
	sospese := false
	for i, v := range voci {
		if sospese {
			esiti = append(esiti, nuovoEsito(v, azSaltato, 0, "creazioni sospese: etichette non applicate"))
			continue
		}
		if i >= imp.MaxFinding {
			esiti = append(esiti, nuovoEsito(v, azSaltato, 0, fmt.Sprintf("oltre max_findings (%d)", imp.MaxFinding)))
			continue
		}
		if scritture >= imp.MaxIssue {
			esiti = append(esiti, nuovoEsito(v, azSaltato, 0, fmt.Sprintf("max_issues (%d) raggiunto", imp.MaxIssue)))
			continue
		}
		esistenti, err := g.cerca(ctx, v)
		if err != nil {
			// Senza sapere cosa esiste gia' si creerebbero doppioni.
			return plugincontract.Output{}, err
		}
		e := decidi(ctx, g, imp, v, esistenti, &scritture)
		esiti = append(esiti, e)
		sospese = e.Action == azCreato && e.Reason == etichetteIgnorate
	}

	conteggi := map[string]int{}
	for _, e := range esiti {
		conteggi[e.Action]++
	}
	riuscite := conteggi[azCreato] + conteggi[azAggiornato] + conteggi[azCommentato] + conteggi[azRiaperto] + conteggi[azInvariato]
	if conteggi[azErrore] > 0 && riuscite == 0 && !imp.DryRun {
		for _, e := range esiti {
			if e.Action == azErrore {
				return plugincontract.Output{}, fmt.Errorf("nessun issue scritto, %d errori: %s", conteggi[azErrore], e.Reason)
			}
		}
	}
	sommario := map[string]any{
		"actions":         conteggi,
		"below_threshold": sotto,
		"discarded":       ing.Scartati,
		"dry_run":         imp.DryRun,
		"repository":      imp.Owner + "/" + imp.Repo,
	}
	righe := make([]map[string]any, 0, len(esiti))
	for _, e := range esiti {
		n := ""
		if e.Issue > 0 {
			n = fmt.Sprintf("#%d", e.Issue)
		}
		righe = append(righe, map[string]any{
			"action": e.Action, "issue": n, "severity": e.Severity,
			"asset": e.Asset, "title": e.Title, "reason": e.Reason,
		})
	}
	render, _ := json.Marshal(map[string]any{"rows": righe})
	return plugincontract.Output{
		Data:   map[string]any{"issues": esiti, "summary": sommario},
		Render: render,
	}, nil
}
