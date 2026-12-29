package flow

import (
	"context"
	"errors"
	"reflect"
	"sync/atomic"
	"testing"

	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"
)

// La ripresa riusa i nodi riusciti e riesegue solo il nodo fallito e ciò che
// sta a valle; un ramo indipendente mai eseguito parte normalmente.
func TestRipresaRieseguiSoloIlFallito(t *testing.T) {
	wf := model.Workflow{
		Nodes: []model.Node{
			{Model: gormID(1), Name: "sorgente", PluginID: "sorgente"},
			{Model: gormID(2), Name: "fragile", PluginID: "fragile"},
			{Model: gormID(3), Name: "dopo", PluginID: "dopo"},
			{Model: gormID(4), Name: "altro", PluginID: "altro"},
			{Model: gormID(5), Name: "filtro", PluginID: "filtro"},
			{Model: gormID(6), Name: "dopo-filtro", PluginID: "dopo-filtro"},
		},
		// Ordine topologico: sorgente, filtro, fragile, altro, dopo,
		// dopo-filtro. Nel primo run (sequenziale) "altro" non arriva a
		// partire: si ferma tutto al fallimento di "fragile".
		Edges: []model.Edge{
			{FromNodeID: 1, FromPort: "out", ToNodeID: 5, ToPort: "in"},
			{FromNodeID: 1, FromPort: "out", ToNodeID: 2, ToPort: "in"},
			{FromNodeID: 1, FromPort: "out", ToNodeID: 4, ToPort: "in"},
			{FromNodeID: 2, FromPort: "out", ToNodeID: 3, ToPort: "in"},
			{FromNodeID: 5, FromPort: "passa", ToNodeID: 6, ToPort: "in"},
		},
	}
	rotto := true
	exec := &execProva{fn: func(_ context.Context, id string, in plugincontract.Input) (plugincontract.Output, error) {
		switch id {
		case "fragile":
			if rotto {
				return plugincontract.Output{}, errors.New("rete giù")
			}
		case "filtro":
			return plugincontract.Output{Data: map[string]any{"blocca": true}}, nil // "passa" non spara
		}
		return plugincontract.Output{Data: map[string]any{"out": id}}, nil
	}}
	e := engineCon(exec, 1)
	primo := e.Run(context.Background(), wf)
	if primo.Status != model.RunFailed {
		t.Fatalf("il primo run doveva fallire: %s", primo.Status)
	}

	if got := firma(primo); !reflect.DeepEqual(got, []string{"1//SUCCESS", "5//SUCCESS", "2//FAILED"}) {
		t.Fatalf("primo run %v", got)
	}

	rotto = false
	var notificati []uint
	for _, par := range []int{1, 4} {
		exec.mu.Lock()
		exec.chiamate = map[string]int{}
		exec.mu.Unlock()
		notificati = nil
		res := engineCon(exec, par).RunConOpzioni(context.Background(), wf, Opzioni{
			Precedenti: primo.Results,
			Notifica:   func(r NodeResult) { notificati = append(notificati, r.NodeID) },
		})
		if res.Status != model.RunSuccess {
			t.Fatalf("par %d: la ripresa doveva riuscire: %s (%v)", par, res.Status, res.Err)
		}
		for id, want := range map[string]int{"sorgente": 0, "filtro": 0, "fragile": 1, "dopo": 1, "altro": 1, "dopo-filtro": 0} {
			if got := exec.quante(id); got != want {
				t.Errorf("par %d: %s eseguito %d volte, atteso %d", par, id, got, want)
			}
		}
		riusati := map[uint]bool{}
		for _, r := range res.Results {
			riusati[r.NodeID] = r.Riusato
		}
		if !riusati[1] || !riusati[5] || riusati[2] || riusati[3] || riusati[4] || riusati[6] {
			t.Errorf("par %d: nodi riusati sbagliati: %v", par, riusati)
		}
		if len(notificati) != len(res.Results) {
			t.Errorf("par %d: %d notifiche per %d risultati", par, len(notificati), len(res.Results))
		}
	}
}

// Un ciclo completo si riusa intero; se il run precedente non l'aveva
// completato, il ciclo riparte (l'iteratore riuscito resta riusato).
func TestRipresaCiclo(t *testing.T) {
	wf := model.Workflow{
		Nodes: []model.Node{
			{Model: gormID(1), Name: "lista", PluginID: "lista"},
			{Model: gormID(2), Name: "giro", PluginID: "giro"},
			{Model: gormID(3), Name: "raccogli", PluginID: "raccogli"},
			{Model: gormID(4), Name: "report", PluginID: "report"},
		},
		Edges: []model.Edge{
			{FromNodeID: 1, FromPort: "out", ToNodeID: 2, ToPort: "in"},
			{FromNodeID: 2, FromPort: "out", ToNodeID: 3, ToPort: "in"},
			{FromNodeID: 3, FromPort: "out", ToNodeID: 4, ToPort: "in"},
		},
	}
	var rompi atomic.Value
	rompi.Store("report")
	exec := &execProva{collects: map[string]bool{"raccogli": true}, fn: func(_ context.Context, id string, in plugincontract.Input) (plugincontract.Output, error) {
		if rompi.Load() == id || (id == "giro" && rompi.Load() == "giro-b" && in.Data["in"] == "b") {
			return plugincontract.Output{}, errors.New("rotto")
		}
		switch id {
		case "lista":
			return plugincontract.Output{Items: []any{"a", "b", "c"}}, nil
		case "giro":
			return plugincontract.Output{Data: map[string]any{"out": in.Data["in"]}}, nil
		}
		return plugincontract.Output{Data: map[string]any{"out": in.Data["in"]}}, nil
	}}

	for _, par := range []int{1, 4} {
		// Fallisce il report, a ciclo concluso: si riprende il ciclo intero.
		rompi.Store("report")
		primo := engineCon(exec, par).Run(context.Background(), wf)
		if primo.Status != model.RunFailed || !primo.Results[0].CicloCompleto {
			t.Fatalf("par %d: primo run %s, ciclo completo %v", par, primo.Status, primo.Results[0].CicloCompleto)
		}
		rompi.Store("")
		exec.mu.Lock()
		exec.chiamate = map[string]int{}
		exec.mu.Unlock()
		res := engineCon(exec, par).RunConOpzioni(context.Background(), wf, Opzioni{Precedenti: primo.Results})
		if res.Status != model.RunSuccess {
			t.Fatalf("par %d: ripresa %s (%v)", par, res.Status, res.Err)
		}
		if exec.quante("lista")+exec.quante("giro")+exec.quante("raccogli") != 0 || exec.quante("report") != 1 {
			t.Fatalf("par %d: doveva girare solo il report: %v", par, exec.chiamate)
		}
		if len(res.Results) != len(primo.Results) {
			t.Errorf("par %d: risultati %v, nel run ripreso %v", par, firma(res), firma(primo))
		}
		for _, r := range res.Results {
			if r.NodeID != 4 && !r.Riusato {
				t.Errorf("par %d: nodo %d giro %q doveva essere riusato", par, r.NodeID, r.Iterazione)
			}
		}

		// Fallisce un giro: il ciclo non è completo e alla ripresa riparte.
		rompi.Store("giro-b")
		primo = engineCon(exec, par).Run(context.Background(), wf)
		if primo.Status != model.RunFailed || primo.Results[0].CicloCompleto {
			t.Fatalf("par %d: con un giro fallito il ciclo non è completo", par)
		}
		rompi.Store("")
		exec.mu.Lock()
		exec.chiamate = map[string]int{}
		exec.mu.Unlock()
		res = engineCon(exec, par).RunConOpzioni(context.Background(), wf, Opzioni{Precedenti: primo.Results})
		if res.Status != model.RunSuccess {
			t.Fatalf("par %d: ripresa %s (%v)", par, res.Status, res.Err)
		}
		if exec.quante("lista") != 0 || exec.quante("giro") != 3 || exec.quante("raccogli") != 1 || exec.quante("report") != 1 {
			t.Fatalf("par %d: il ciclo doveva ripartire intero, iteratore escluso: %v", par, exec.chiamate)
		}
		if !res.Results[0].Riusato || !res.Results[0].CicloCompleto {
			t.Errorf("par %d: iteratore riusato %v, ciclo completo %v", par, res.Results[0].Riusato, res.Results[0].CicloCompleto)
		}
	}
}
