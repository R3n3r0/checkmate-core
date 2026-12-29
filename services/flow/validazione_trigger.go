package flow

import (
	"encoding/json"
	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/services/findings"
	"strings"
)

// validaSelettore controlla il selettore degli asset di un trigger e lo
// porta nella forma salvata (tag in minuscolo).
func validaSelettore(sel *dto.TriggerAssets) (*dto.TriggerAssets, error) {
	if sel == nil {
		return nil, nil
	}
	out := *sel
	out.Param = strings.TrimSpace(out.Param)
	if out.Param == "" {
		return nil, errParam("assets.param: serve il parametro del workflow che riceve l'host dell'asset")
	}
	if out.Tag = strings.TrimSpace(out.Tag); out.Tag != "" {
		t, ok := findings.NormalizeTag(out.Tag)
		if !ok {
			return nil, errParam("assets.tag non valido")
		}
		out.Tag = t
	}
	out.Criticality = strings.ToLower(strings.TrimSpace(out.Criticality))
	if model.CriticalityRankOf(out.Criticality) < 0 {
		return nil, errParam("assets.criticality deve essere low, medium, high, critical o vuota")
	}
	return &out, nil
}

// validaValoriTrigger controlla i valori di un trigger contro i parametri
// del workflow e li ritorna serializzati. Con un selettore degli asset il
// parametro dell'host lo dà l'asset: non va fra i valori, e per il
// controllo vale come dato.
func validaValoriTrigger(wf *model.Workflow, dati map[string]any, sel *dto.TriggerAssets) (string, error) {
	defs, err := parametriDi(wf)
	if err != nil {
		return "", err
	}
	prova := make(map[string]any, len(dati)+1)
	for k, v := range dati {
		prova[k] = v
	}
	if sel != nil {
		var def *dto.WorkflowParam
		for i := range defs {
			if defs[i].Name == sel.Param {
				def = &defs[i]
			}
		}
		if def == nil {
			return "", errParam("assets.param: il workflow non ha il parametro %q", clipParam(sel.Param))
		}
		if def.Type != ParamString {
			return "", errParam("assets.param: il parametro %q riceve un host e deve essere di tipo %q", def.Name, ParamString)
		}
		if _, ok := dati[sel.Param]; ok {
			return "", errParam("il parametro %q lo dà l'asset: non va anche fra i params", sel.Param)
		}
		prova[sel.Param] = "asset.example"
	}
	if _, err := RisolviParametri(defs, prova); err != nil {
		return "", err
	}
	if len(dati) == 0 {
		return "", nil
	}
	b, err := json.Marshal(dati)
	if err != nil {
		return "", err
	}
	if len(b) > MaxParametriBytes {
		return "", errParam("parametri oltre %d byte", MaxParametriBytes)
	}
	return string(b), nil
}
