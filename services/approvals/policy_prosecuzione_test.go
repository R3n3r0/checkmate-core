package approvals

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/services/identita"
	"go-va-continous-scanner/services/policy"
	"go-va-continous-scanner/services/runctx"
)

// TestProsecuzioneAspettaIGiri: un run con una richiesta della policy
// ancora aperta su un giro in attesa non prosegue a ogni decisione, ma
// quando sono decise tutte quelle dei giri. Il gate e le richieste fuori dai
// cicli non cambiano.
func TestProsecuzioneAspettaIGiri(t *testing.T) {
	db := dbPolicy(t)
	s := NuovoServizio(NewStore(db), nil)
	var prosecuzioni atomic.Int32
	fatto := make(chan struct{}, 10)
	s.Prosegui = func(context.Context, uint) error {
		prosecuzioni.Add(1)
		fatto <- struct{}{}
		return nil
	}
	run := runDi(20, nil, policy.SoggettoPersona, "anna@example.com")
	for _, g := range []string{"0", "1"} {
		if err := db.Create(&model.NodeRun{RunID: 20, NodeID: 3, Iterazione: g, Status: model.RunWaiting}).Error; err != nil {
			t.Fatal(err)
		}
	}
	e0, _ := s.ChiediPerPolicy(context.Background(), RichiestaPolicy{Run: run, NodoID: 3, Iterazione: "0", Impronta: "h"})
	e1, _ := s.ChiediPerPolicy(context.Background(), RichiestaPolicy{Run: run, NodoID: 3, Iterazione: "1", Impronta: "h"})
	bea := Decisore{Ruolo: model.RoleOperator, Nome: "bea", Identita: identita.DiPersona("sub-bea", "bea@example.com")}

	if _, err := s.Decidi(e0.ID, "approve", bea, ""); err != nil {
		t.Fatal(err)
	}
	aperti, err := s.Store.giriInAttesa(20)
	if err != nil || !aperti {
		t.Fatalf("giri in attesa: %v %v", aperti, err)
	}
	s.DopoAttesa(20)
	// avvia esce subito senza proseguire: nessuna goroutine aspetta.
	time.Sleep(50 * time.Millisecond)
	if prosecuzioni.Load() != 0 {
		t.Fatal("il run è proseguito con un giro ancora da decidere")
	}
	if _, err := s.Decidi(e1.ID, "reject", bea, ""); err != nil {
		t.Fatal(err)
	}
	select {
	case <-fatto:
	case <-time.After(5 * time.Second):
		t.Fatal("decisi tutti i giri, il run non prosegue")
	}
	if aperti, _ := s.Store.giriInAttesa(20); aperti {
		t.Fatal("nessun giro aperto")
	}
	// daApplicare vede le decisioni dei giri (Iterazione).
	if da, err := s.Store.daApplicare(20); err != nil || len(da) != 2 {
		t.Fatalf("da applicare: %d %v", len(da), err)
	}
}

// Il gate non vede le richieste della policy sullo stesso nodo.
func TestGateIgnoraLaPolicy(t *testing.T) {
	db := dbPolicy(t)
	e := New(registroVuoto{})
	e.Servizio = NuovoServizio(NewStore(db), nil)
	run := runctx.Nuovo(1, 1, nil)
	if _, err := e.Servizio.ChiediPerPolicy(context.Background(), RichiestaPolicy{Run: run, NodoID: 7, Impronta: "h"}); err == nil {
		t.Fatal("attesa un'attesa")
	}
	ctx := runctx.ConNodo(runctx.ConRun(context.Background(), run), runctx.Nodo{ID: 7})
	_, err := e.Execute(ctx, ID, plugincontract.Input{Data: map[string]any{PortIn: "x"}})
	var a *Attesa
	if !errors.As(err, &a) || a.NeiCicli {
		t.Fatalf("il gate apre la sua: %v", err)
	}
	var n int64
	db.Model(&model.Approval{}).Count(&n)
	if n != 2 {
		t.Fatalf("richieste: %d", n)
	}
}
