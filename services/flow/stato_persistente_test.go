package flow

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"
)

func TestStatoPersistente(t *testing.T) {
	s, c, _ := servizioStato(t)
	wf := catena(t, s, "contatore@so")
	nodo := wf.Nodes[0].ID
	for i := 1; i <= 3; i++ {
		r, err := s.Run(context.Background(), wf.ID)
		if err != nil || r.Status != model.RunSuccess {
			t.Fatalf("run %d: %v %+v", i, err, r)
		}
		nr := esitoNodo(t, r, nodo)
		var out plugincontract.Output
		if err := json.Unmarshal(nr.Output, &out); err != nil {
			t.Fatal(err)
		}
		if out.Data["out"] != float64(i) {
			t.Fatalf("run %d: contatore a %v", i, out.Data["out"])
		}
		// Lo stato non finisce nell'esito salvato.
		if strings.Contains(string(nr.Output), `"state"`) {
			t.Fatalf("stato nell'esito del run: %s", nr.Output)
		}
	}
	if st := c.visti["contatore@so"][0].State; st != nil {
		t.Fatalf("alla prima esecuzione lo stato deve essere vuoto: %s", st)
	}

	stati, err := s.StatiNodi(wf.ID)
	if err != nil || len(stati) != 1 || stati[0].NodeID != nodo || stati[0].PluginID != "contatore@so" || stati[0].Size != len(`{"N":3}`) {
		t.Fatalf("StatiNodi: %+v %v", stati, err)
	}
	if err := s.AzzeraStato(wf.ID, nodo); err != nil {
		t.Fatal(err)
	}
	if err := s.AzzeraStato(wf.ID, nodo); err != ErrStatoNonTrovato {
		t.Fatalf("secondo azzeramento: %v", err)
	}
	if _, err := s.StatiNodi(9999); err == nil {
		t.Fatal("workflow inesistente")
	}
	r, _ := s.Run(context.Background(), wf.ID)
	if !strings.Contains(string(esitoNodo(t, r, nodo).Output), `"out":1`) {
		t.Fatalf("dopo l'azzeramento il contatore riparte da 1: %s", esitoNodo(t, r, nodo).Output)
	}

	// Un altro workflow con lo stesso plugin ha il suo stato.
	altro := catena(t, s, "contatore@so")
	r, _ = s.Run(context.Background(), altro.ID)
	if !strings.Contains(string(esitoNodo(t, r, altro.Nodes[0].ID).Output), `"out":1`) {
		t.Fatal("lo stato di un nodo non deve passare a un altro workflow")
	}

	// Cancellare il workflow cancella lo stato.
	if err := s.Delete(wf.ID); err != nil {
		t.Fatal(err)
	}
	var n int64
	s.db.Model(&model.PluginState{}).Where("workflow_id = ?", wf.ID).Count(&n)
	if n != 0 {
		t.Fatalf("%d stati rimasti dopo la cancellazione del workflow", n)
	}
}

func TestStatoSegueIlNodo(t *testing.T) {
	s, _, db := servizioStato(t)
	wf := catena(t, s, "contatore@so")
	if _, err := s.Run(context.Background(), wf.ID); err != nil {
		t.Fatal(err)
	}
	// Il nodo cambia plugin: è un nodo nuovo, e lo stato del vecchio sparisce.
	_, err := s.Update(wf.ID, &dto.WorkflowUpdateRequest{Name: "stato", Nodes: []dto.NodeCreateDTO{
		{ID: wf.Nodes[0].ID, Key: "n0", Name: "n0", PluginID: "cancella@so"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	var n int64
	db.Model(&model.PluginState{}).Count(&n)
	if n != 0 {
		t.Fatalf("stato del nodo rimosso ancora presente: %d", n)
	}
}

func TestStatoRifiutato(t *testing.T) {
	s, _, db := servizioStato(t)
	conta := func() int64 {
		var n int64
		db.Model(&model.PluginState{}).Count(&n)
		return n
	}
	for _, c := range []struct{ plugin, msg string }{
		{"abusivo@so", "senza dichiararlo"},
		{"grosso@so", "oltre il limite"},
	} {
		wf := catena(t, s, c.plugin)
		r, err := s.Run(context.Background(), wf.ID)
		if err != nil {
			t.Fatal(err)
		}
		if r.Status != model.RunFailed || !strings.Contains(r.Error, c.msg) {
			t.Errorf("%s: %s %q", c.plugin, r.Status, r.Error)
		}
	}
	if conta() != 0 {
		t.Fatal("uno stato rifiutato è stato salvato")
	}

	// Dentro un ciclo lo stato è in sola lettura.
	wf := catena(t, s, "iter@so", "contatore@so")
	r, _ := s.Run(context.Background(), wf.ID)
	if r.Status != model.RunFailed || !strings.Contains(r.Error, "dentro un ciclo") || conta() != 0 {
		t.Fatalf("stato in un ciclo: %s %q", r.Status, r.Error)
	}

	// null cancella.
	wf = catena(t, s, "cancella@so")
	db.Create(&model.PluginState{WorkflowID: wf.ID, NodeID: wf.Nodes[0].ID, PluginID: "cancella@so", State: `{"x":1}`})
	if r, _ := s.Run(context.Background(), wf.ID); r.Status != model.RunSuccess || conta() != 0 {
		t.Fatalf("null non ha cancellato: %s %d", r.Status, conta())
	}

	// Uno stato scritto da un altro plugin non viene passato.
	wf = catena(t, s, "contatore@so")
	db.Create(&model.PluginState{WorkflowID: wf.ID, NodeID: wf.Nodes[0].ID, PluginID: "altro@so", State: `{"N":41}`})
	r, _ = s.Run(context.Background(), wf.ID)
	if !strings.Contains(string(esitoNodo(t, r, wf.Nodes[0].ID).Output), `"out":1`) {
		t.Fatalf("stato di un altro plugin passato: %s", esitoNodo(t, r, wf.Nodes[0].ID).Output)
	}
}
