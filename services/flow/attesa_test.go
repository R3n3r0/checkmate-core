package flow

import (
	"context"
	"errors"
	"strings"
	"testing"

	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"
)

// attesaProva è l'errore con cui un nodo finto chiede l'attesa, come
// approvals.Attesa.
type attesaProva struct{}

func (attesaProva) Error() string  { return "in attesa di approvazione (richiesta 7)" }
func (attesaProva) InAttesa() bool { return true }

// grafoAttesa: sorgente(1) -> gate(2); gate.pending -> notifica(3);
// gate.approved -> dopo(4); sorgente.findings -> eventi(5, barriera);
// sorgente.out -> laterale(6), che non dipende dal gate.
func grafoAttesa() model.Workflow {
	return model.Workflow{
		Nodes: []model.Node{
			{Model: gormID(1), Name: "sorgente", PluginID: "sorgente"},
			{Model: gormID(2), Name: "gate", PluginID: "gate"},
			{Model: gormID(3), Name: "notifica", PluginID: "notifica"},
			{Model: gormID(4), Name: "dopo", PluginID: "dopo"},
			{Model: gormID(5), Name: "eventi", PluginID: "eventi"},
			{Model: gormID(6), Name: "laterale", PluginID: "laterale"},
		},
		Edges: []model.Edge{
			{FromNodeID: 1, FromPort: "out", ToNodeID: 2, ToPort: "in"},
			{FromNodeID: 2, FromPort: "pending", ToNodeID: 3, ToPort: "alert"},
			{FromNodeID: 2, FromPort: "approved", ToNodeID: 4, ToPort: "in"},
			{FromNodeID: 1, FromPort: "findings", ToNodeID: 5, ToPort: "findings"},
			{FromNodeID: 1, FromPort: "out", ToNodeID: 6, ToPort: "in"},
		},
	}
}

// execAttesa: il gate aspetta finché deciso è false, poi emette approved.
func execAttesa(deciso bool) *execProva {
	return &execProva{liberi: true, fn: func(_ context.Context, id string, _ plugincontract.Input) (plugincontract.Output, error) {
		switch id {
		case "gate":
			if !deciso {
				return plugincontract.Output{Data: map[string]any{"pending": map[string]any{"title": "Approvazione richiesta"}}}, attesaProva{}
			}
			return plugincontract.Output{Data: map[string]any{"approved": "ok", "decision": map[string]any{"status": "approved"}}}, nil
		case "sorgente":
			return plugincontract.Output{Data: map[string]any{"out": "x", "findings": []any{}}}, nil
		}
		return plugincontract.Output{Data: map[string]any{"out": id}}, nil
	}}
}

func esitoDi(res Result, id uint) (NodeResult, bool) {
	for _, r := range res.Results {
		if r.NodeID == id && r.Iterazione == "" {
			return r, true
		}
	}
	return NodeResult{}, false
}

// Un nodo in attesa: il run è WAITING, le porte già emesse dal nodo (la
// richiesta) fanno girare i nodi a valle, le altre no; il ramo che non
// dipende dal gate gira; la barriera e PrimaFase aspettano la fine vera.
func TestAttesaFermaIlRun(t *testing.T) {
	for _, par := range []int{1, 4} {
		d := &diario{}
		exec := execAttesa(false)
		res := engineCon(exec, par).RunConOpzioni(context.Background(), grafoAttesa(), d.opzioni())
		if res.Status != model.RunWaiting || res.Err != nil {
			t.Fatalf("par %d: stato %s, err %v", par, res.Status, res.Err)
		}
		g, ok := esitoDi(res, 2)
		if !ok || g.Status != model.RunWaiting || g.Err == nil || !strings.Contains(g.Err.Error(), "richiesta 7") {
			t.Fatalf("par %d: gate %#v", par, g)
		}
		if _, ok := g.Output.Data["pending"]; !ok {
			t.Fatalf("par %d: la richiesta non è nell'output del gate", par)
		}
		for id, atteso := range map[uint]model.RunStatus{1: model.RunSuccess, 3: model.RunSuccess, 4: model.RunSkipped, 6: model.RunSuccess} {
			if r, ok := esitoDi(res, id); !ok || r.Status != atteso {
				t.Errorf("par %d: nodo %d %v, atteso %s", par, id, r.Status, atteso)
			}
		}
		if exec.quante("eventi") != 0 || d.fasi != 0 {
			t.Fatalf("par %d: la barriera non parte durante l'attesa (eventi %d, fasi %d)", par, exec.quante("eventi"), d.fasi)
		}
		if exec.quante("dopo") != 0 {
			t.Fatalf("par %d: il ramo approved non deve girare", par)
		}
	}
}

// Un errore altrove vince sull'attesa: il run è FAILED.
func TestAttesaConUnErroreFallisce(t *testing.T) {
	exec := execAttesa(false)
	base := exec.fn
	exec.fn = func(ctx context.Context, id string, in plugincontract.Input) (plugincontract.Output, error) {
		if id == "laterale" {
			return plugincontract.Output{}, errors.New("rotto")
		}
		return base(ctx, id, in)
	}
	res := engineCon(exec, 2).Run(context.Background(), grafoAttesa())
	if res.Status != model.RunFailed || res.Err == nil || !strings.Contains(res.Err.Error(), "rotto") {
		t.Fatalf("stato %s, err %v", res.Status, res.Err)
	}
	if g, _ := esitoDi(res, 2); g.Status != model.RunWaiting {
		t.Fatalf("il gate resta WAITING anche nel run fallito: %s", g.Status)
	}
}

// Dentro un ciclo l'attesa non è ammessa: il nodo fallisce con un motivo
// chiaro.
func TestAttesaDentroUnCicloFallisce(t *testing.T) {
	wf := model.Workflow{
		Nodes: []model.Node{
			{Model: gormID(1), Name: "elenco", PluginID: "elenco"},
			{Model: gormID(2), Name: "gate", PluginID: "gate"},
		},
		Edges: []model.Edge{{FromNodeID: 1, FromPort: "item", ToNodeID: 2, ToPort: "in"}},
	}
	exec := &execProva{liberi: true, fn: func(_ context.Context, id string, _ plugincontract.Input) (plugincontract.Output, error) {
		if id == "elenco" {
			return plugincontract.Output{Items: []any{"a", "b"}, ItemsPort: "item"}, nil
		}
		return plugincontract.Output{Data: map[string]any{}}, attesaProva{}
	}}
	res := engineCon(exec, 1).Run(context.Background(), wf)
	if res.Status != model.RunFailed || res.Err == nil || !strings.Contains(res.Err.Error(), "ciclo") {
		t.Fatalf("stato %s, err %v", res.Status, res.Err)
	}
}

// La prosecuzione: con gli esiti salvati alla pausa, la sorgente e il ramo
// laterale si riusano, il gate si riesegue e trova la decisione, la
// notifica non riparte (la richiesta non esce più), il ramo approved e la
// barriera girano.
func TestAttesaProsegueConLaDecisione(t *testing.T) {
	d := &diario{}
	primo := engineCon(execAttesa(false), 2).RunConOpzioni(context.Background(), grafoAttesa(), d.opzioni())
	if primo.Status != model.RunWaiting {
		t.Fatalf("primo tratto: %s", primo.Status)
	}
	d2 := &diario{}
	exec := execAttesa(true)
	op := d2.opzioni()
	op.Precedenti = primo.Results
	res := engineCon(exec, 2).RunConOpzioni(context.Background(), grafoAttesa(), op)
	if res.Status != model.RunSuccess {
		t.Fatalf("stato %s, err %v", res.Status, res.Err)
	}
	if exec.quante("sorgente") != 0 || exec.quante("laterale") != 0 {
		t.Fatalf("sorgente %d, laterale %d: andavano riusate", exec.quante("sorgente"), exec.quante("laterale"))
	}
	if exec.quante("gate") != 1 || exec.quante("dopo") != 1 || exec.quante("eventi") != 1 || d2.fasi != 1 {
		t.Fatalf("gate %d, dopo %d, eventi %d, fasi %d", exec.quante("gate"), exec.quante("dopo"), exec.quante("eventi"), d2.fasi)
	}
	if exec.quante("notifica") != 0 {
		t.Fatal("la richiesta non va notificata di nuovo")
	}
	if r, _ := esitoDi(res, 3); r.Status != model.RunSkipped {
		t.Fatalf("notifica %s, attesa SKIPPED", r.Status)
	}
}

func TestMotivoAttesa(t *testing.T) {
	rs := []NodeResult{
		{NodeID: 1, Status: model.RunSuccess},
		{NodeID: 2, Status: model.RunWaiting, Err: errors.New("in attesa di approvazione (richiesta 3)")},
	}
	if got := motivoAttesa(rs); got != "in attesa di approvazione (richiesta 3)" {
		t.Fatalf("motivo %q", got)
	}
	if motivoAttesa(nil) != "in attesa" {
		t.Fatal("motivo di default")
	}
}

// propriEsiti: i nodi che l'engine ha riusato dagli esiti salvati alla pausa
// tornano come eseguiti dal run stesso, con la loro durata.
func TestPropriEsiti(t *testing.T) {
	prec := []NodeResult{{NodeID: 1, Status: model.RunSuccess, Durata: 5}, {NodeID: 2, Status: model.RunSuccess, Riusato: true}}
	rs := []NodeResult{{NodeID: 1, Riusato: true}, {NodeID: 2, Riusato: true}, {NodeID: 3}}
	propriEsiti(rs, prec)
	if rs[0].Riusato || rs[0].Durata != 5 {
		t.Fatalf("nodo 1: %#v", rs[0])
	}
	if !rs[1].Riusato {
		t.Fatal("nodo 2 era riusato da un altro run già prima della pausa")
	}
}
