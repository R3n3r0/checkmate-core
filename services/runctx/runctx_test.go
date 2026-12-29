package runctx

import (
	"context"
	"strings"
	"sync"
	"testing"
)

func TestSegretiMascherati(t *testing.T) {
	s := &Segreti{}
	lungo := "1.a.1767225600.nonce.firma-lunga-abc"
	s.Registra(lungo)
	s.Registra(lungo)
	s.Registra("corto")
	testo := `{"url":"https://c.example/approve#t=` + lungo + `","x":"corto"}`
	got := s.Maschera(testo)
	if strings.Contains(got, lungo) || !strings.Contains(got, Maschera) {
		t.Fatalf("segreto non mascherato: %s", got)
	}
	if !strings.Contains(got, "corto") {
		t.Fatal("un valore corto non è un segreto")
	}
	var nulli *Segreti
	nulli.Registra(lungo)
	if nulli.Maschera(testo) != testo {
		t.Fatal("Segreti nil deve lasciare il testo com'è")
	}

	// Uso concorrente.
	var wg sync.WaitGroup
	for i := range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s.Registra(strings.Repeat("s", minSegreto+i))
			_ = s.Maschera(testo)
		}()
	}
	wg.Wait()
}

func TestContesto(t *testing.T) {
	ctx := context.Background()
	if _, ok := RunDi(ctx); ok {
		t.Fatal("run in un contesto vuoto")
	}
	r := Nuovo(5, 2, nil)
	if len(r.Catena) != 1 || r.Catena[0] != 5 || r.Segreti == nil {
		t.Fatalf("run %#v", r)
	}
	ctx = ConNodo(ConRun(ctx, r), Nodo{ID: 9, Iterazione: "2"})
	got, ok := RunDi(ctx)
	n, ok2 := NodoDi(ctx)
	if !ok || !ok2 || got.ID != 5 || got.WorkflowID != 2 || n.ID != 9 || n.Iterazione != "2" {
		t.Fatalf("contesto: %#v %#v", got, n)
	}
	if _, ok := NodoDi(ConNodo(context.Background(), Nodo{})); ok {
		t.Fatal("nodo senza ID")
	}
}
