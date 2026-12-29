package flow

import (
	"context"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"
)

// Run esegue il workflow. Un errore in un nodo ferma il ramo e marca il run
// come FAILED; dentro un ciclo, però, l'errore su un elemento non impedisce agli
// altri di essere elaborati (una riga di CSV malformata non deve far perdere le
// altre novecento). Vedi esegui per cosa succede ai rami in parallelo.
func (e *Engine) Run(ctx context.Context, wf model.Workflow) Result {
	return e.RunConOpzioni(ctx, wf, Opzioni{})
}

// RunConOpzioni è Run con la ripresa di un run precedente e la notifica
// dell'avanzamento.
func (e *Engine) RunConOpzioni(ctx context.Context, wf model.Workflow, op Opzioni) Result {
	order, err := topoSort(wf.Nodes, wf.Edges)
	if err != nil {
		return Result{Status: model.RunFailed, Err: err}
	}

	c := &contesto{
		incoming:  map[uint][]model.Edge{},
		adiacenti: map[uint][]uint{},
		plugin:    map[uint]string{},
	}
	for _, n := range wf.Nodes {
		c.plugin[n.ID] = n.PluginID
	}
	for _, ed := range wf.Edges {
		c.incoming[ed.ToNodeID] = append(c.incoming[ed.ToNodeID], ed)
		c.adiacenti[ed.FromNodeID] = append(c.adiacenti[ed.FromNodeID], ed.ToNodeID)
	}

	desc, _ := e.exec.(Descrittore)
	c.aggrega = func(n model.Node) bool {
		if desc == nil {
			return false
		}
		m, ok := desc.ManifestOf(n.PluginID)
		return ok && m.Collects
	}

	par := e.parallelismo()
	x := &esecuzione{
		e: e, c: c,
		par:       par,
		seq:       par == 1,
		pool:      make(chan struct{}, par),
		notifica:  op.Notifica,
		barriera:  op.Barriera,
		primaFase: op.PrimaFase,
		prima:     op.PrimaDelNodo,
		dopo:      op.DopoIlNodo,
	}
	if op.Precedenti != nil {
		x.prepara(op.Precedenti)
	}

	a := x.nuovoAmbito(order, "", nil, map[uint]plugincontract.Output{}, map[uint]bool{}, true, nil)
	return chiudi(a.esegui(ctx))
}

// chiudi trasforma le voci in ordine nel risultato del run: il primo errore
// nell'ordine topologico diventa l'errore del run, qualunque nodo sia fallito
// per primo nel tempo. Così anche l'errore, come l'ordine, non dipende da chi
// vince una corsa.
//
// Un run senza errori con un nodo in attesa è WAITING; con un errore è
// FAILED anche se un nodo aspettava: la ripresa manuale ritroverà la
// richiesta ancora aperta.
func chiudi(voci []voce) Result {
	res := Result{Status: model.RunSuccess}
	attesa := false
	for _, v := range voci {
		if v.ha {
			res.Results = append(res.Results, v.res)
		}
		attesa = attesa || v.attesa
		if v.err != nil {
			res.Status = model.RunFailed
			if res.Err == nil {
				res.Err = v.err
			}
		}
	}
	if res.Status == model.RunSuccess && attesa {
		res.Status = model.RunWaiting
	}
	return res
}
