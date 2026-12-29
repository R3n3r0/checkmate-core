package flow

import (
	"encoding/json"
	"fmt"
	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/model"
)

// parametriDi legge le definizioni salvate di un workflow.
func parametriDi(wf *model.Workflow) ([]dto.WorkflowParam, error) {
	if wf.Params == "" {
		return nil, nil
	}
	var defs []dto.WorkflowParam
	if err := json.Unmarshal([]byte(wf.Params), &defs); err != nil {
		return nil, fmt.Errorf("parametri del workflow %d illeggibili: %w", wf.ID, err)
	}
	return defs, nil
}

// codificaParametri serializza le definizioni per il modello; nil se non ce
// ne sono.
func codificaParametri(defs []dto.WorkflowParam) (string, error) {
	if len(defs) == 0 {
		return "", nil
	}
	b, err := json.Marshal(defs)
	return string(b), err
}

// valoriDelRun legge i valori salvati in un run.
func valoriDelRun(run *model.WorkflowRun) (map[string]any, error) {
	if run.Params == "" {
		return nil, nil
	}
	var v map[string]any
	if err := json.Unmarshal([]byte(run.Params), &v); err != nil {
		return nil, fmt.Errorf("parametri del run %d illeggibili: %w", run.ID, err)
	}
	return v, nil
}

// conParametri ritorna una copia del workflow con i valori applicati alle
// config dei nodi. Il workflow salvato non cambia: l'impronta del grafo
// (ripresa) resta quella con i segnaposto.
func conParametri(wf *model.Workflow, valori map[string]any) (model.Workflow, error) {
	out := *wf
	out.Nodes = make([]model.Node, len(wf.Nodes))
	for i, n := range wf.Nodes {
		cfg, err := SostituisciParametri(n.Config, valori)
		if err != nil {
			return out, errParam("nodo %q: %s", n.Name, err.Error())
		}
		n.Config = cfg
		out.Nodes[i] = n
	}
	return out, nil
}
