package main

import (
	"context"
	"encoding/json"
	"fmt"
	"path"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/consegna"
	"go-va-continous-scanner/plugins/findingkit"
)

// --- esecuzione ---

const (
	azPianificata = "planned"
	azAperta      = "opened"
	azEsiste      = "exists"
	azSaltata     = "skipped"
	azErrore      = "error"
)

// esitoPR e' un elemento dell'uscita prs.
type esitoPR struct {
	Action string `json:"action"`
	ID     string `json:"id,omitempty"`
	Branch string `json:"branch,omitempty"`
	File   string `json:"file,omitempty"`
	Title  string `json:"title,omitempty"`
	Number int    `json:"number,omitempty"`
	URL    string `json:"url,omitempty"`
	Reason string `json:"reason,omitempty"`
}

func (remediationPR) Execute(ctx context.Context, in plugincontract.Input) (plugincontract.Output, error) {
	imp, err := leggiConfig(in.Config)
	if err != nil {
		return plugincontract.Output{}, err
	}
	if err := repoAmmesso(imp); err != nil {
		return plugincontract.Output{}, err
	}
	// Le porte si leggono per nome esatto, senza la tolleranza di
	// xform.SoloValore: il piano deve arrivare proprio sulla porta plan, che
	// e' l'unica su cui l'host verifica l'approvazione.
	grezzoFinding, conFinding := valorePorta(in.Data, plugincontract.FindingsPort)
	pianoGrezzo, conPiano := valorePorta(in.Data, "plan")
	switch {
	case imp.Modo == modoDryRun && conPiano:
		return plugincontract.Output{}, fmt.Errorf("in dry_run l'ingresso plan non si usa: il piano approvato va a un secondo nodo in apply")
	case imp.Modo == modoApply && conFinding:
		return plugincontract.Output{}, fmt.Errorf("in apply l'ingresso findings non si usa: si apre solo il piano approvato, sulla porta plan")
	case imp.Modo == modoApply && !conPiano:
		return plugincontract.Output{}, fmt.Errorf("in apply serve il piano: collega la porta plan all'uscita approved di approval-gate")
	}

	ctx, cancel := context.WithTimeout(ctx, imp.timeout)
	defer cancel()
	f, err := nuovaForgia(imp)
	if err != nil {
		return plugincontract.Output{}, err
	}

	var esiti []esitoPR
	var avvisi []string
	var piano *Piano
	if imp.Modo == modoDryRun {
		if !conFinding {
			return plugincontract.Output{}, fmt.Errorf("nessun finding in ingresso: collega la porta findings")
		}
		ing, err := consegna.Decodifica(grezzoFinding)
		if err != nil {
			return plugincontract.Output{}, err
		}
		piano, esiti, avvisi, err = pianifica(ctx, f, imp, ing.Voci)
		if err != nil {
			return plugincontract.Output{}, err
		}
	} else {
		p, err := LeggiPiano(pianoGrezzo, imp)
		if err != nil {
			return plugincontract.Output{}, err
		}
		esiti = applica(ctx, f, imp, p)
		aperte, errori := 0, 0
		for _, e := range esiti {
			switch e.Action {
			case azAperta:
				aperte++
			case azErrore:
				errori++
			}
		}
		if errori > 0 && aperte == 0 {
			for _, e := range esiti {
				if e.Action == azErrore {
					return plugincontract.Output{}, fmt.Errorf("nessuna PR aperta, %d errori: %s", errori, e.Reason)
				}
			}
		}
	}

	conteggi := map[string]int{}
	for _, e := range esiti {
		conteggi[e.Action]++
	}
	sommario := map[string]any{
		"mode": imp.Modo, "provider": imp.Provider, "repository": imp.Repo, "actions": conteggi, "warnings": avvisi,
	}
	righe := make([]map[string]any, 0, len(esiti))
	for _, e := range esiti {
		n := ""
		if e.Number > 0 {
			n = fmt.Sprintf("#%d", e.Number)
		}
		righe = append(righe, map[string]any{"action": e.Action, "branch": e.Branch, "file": e.File, "title": e.Title, "pr": n, "reason": e.Reason})
	}
	dati := map[string]any{"prs": esiti, "summary": sommario}
	if piano != nil && len(piano.Items) > 0 {
		sommario["plan_digest"] = piano.Digest
		dati["plan"] = piano
	}
	render, _ := json.Marshal(map[string]any{"rows": righe})
	return plugincontract.Output{Data: dati, Render: render}, nil
}

// valorePorta ritorna il valore di una porta, se c'e' e non e' nullo.
func valorePorta(dati map[string]any, porta string) (any, bool) {
	v, ok := dati[porta]
	return v, ok && v != nil
}

// assetAmmesso applica il glob asset della config.
func assetAmmesso(imp impostazioni, asset string) bool {
	return imp.Asset == "" || findingkit.Glob(imp.Asset, asset)
}

// nomeBase e' l'ultimo segmento di un percorso.
func nomeBase(p string) string { return path.Base(p) }
