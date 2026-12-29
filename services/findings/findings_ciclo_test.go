package findings

import (
	"strconv"
	"testing"

	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"
)

// TestOtherWorkflowUntouched verifica che un run risolva solo i finding del
// proprio workflow.
func TestOtherWorkflowUntouched(t *testing.T) {
	s, db := newStore(t)
	if _, err := s.RecordRun(1, 7, model.RunSuccess, []plugincontract.Output{out(finding("a", "k", "", "t"))}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RecordRun(2, 8, model.RunSuccess, nil); err != nil {
		t.Fatal(err)
	}
	if f := byKey(t, db, "k"); f.Status != model.FindingOpen {
		t.Fatal("il run di un altro workflow ha risolto il finding")
	}
}

// TestOverflowDoesNotResolve verifica il tetto per run e che un run
// troncato non risolva nulla.
func TestOverflowDoesNotResolve(t *testing.T) {
	s, db := newStore(t)
	record(t, s, 1, model.RunSuccess, out(finding("old", "k", "", "t")))

	many := make([]plugincontract.Finding, MaxPerRun+5)
	for i := range many {
		many[i] = finding("h", "tcp/"+strconv.Itoa(i), "", "t")
	}
	st := record(t, s, 2, model.RunSuccess, out(many...))
	if st.Overflow != 5 || st.New != MaxPerRun || st.Resolved != 0 {
		t.Fatalf("stats %+v", st)
	}
	var n int64
	db.Model(&model.Finding{}).Count(&n)
	if n != MaxPerRun+1 {
		t.Fatalf("finding salvati %d, attesi %d", n, MaxPerRun+1)
	}
	if f := byKey(t, db, "k"); f.Status != model.FindingOpen {
		t.Fatal("un run oltre il tetto non deve risolvere")
	}
}

// TestRamoSaltatoNonRisolve verifica che un run riuscito risolva solo i
// finding dei nodi che ha eseguito: un ramo saltato (filtro, router) non ha
// visto nulla, quindi i suoi finding restano aperti.
func TestRamoSaltatoNonRisolve(t *testing.T) {
	s, db := newStore(t)
	run := func(runID uint, nodes ...NodeOutput) {
		t.Helper()
		if _, err := s.RecordRunNodes(runID, 1, model.RunSuccess, nodes, nil); err != nil {
			t.Fatal(err)
		}
	}
	a := finding("h", "tcp/22", "", "22")
	b := finding("h", "tcp/80", "", "80")
	run(1, NodeOutput{NodeID: 10, Ran: true, Output: out(a)}, NodeOutput{NodeID: 20, Ran: true, Output: out(b)})

	// Run 2: il nodo 20 è saltato; il nodo 10 non riporta più a.
	run(2, NodeOutput{NodeID: 10, Ran: true, Output: out()}, NodeOutput{NodeID: 20, Ran: false})
	if f := byKey(t, db, "tcp/80"); f.Status != model.FindingOpen {
		t.Errorf("il finding del ramo saltato è %s, atteso open", f.Status)
	}
	if f := byKey(t, db, "tcp/22"); f.Status != model.FindingResolved {
		t.Errorf("il finding del nodo eseguito è %s, atteso resolved", f.Status)
	}

	// Run 3: il nodo 20 gira e non riporta più b: ora si risolve.
	run(3, NodeOutput{NodeID: 20, Ran: true, Output: out()})
	if f := byKey(t, db, "tcp/80"); f.Status != model.FindingResolved {
		t.Errorf("dopo l'esecuzione del nodo il finding è %s, atteso resolved", f.Status)
	}
}

// TestNodoSenzaUscitaFindingsNonRisolve: un nodo riuscito che non emette
// l'uscita findings (controllo non avvenuto, host giù) non risolve i suoi
// finding; basta un giro così, in un nodo che itera, per non risolvere nulla.
func TestNodoSenzaUscitaFindingsNonRisolve(t *testing.T) {
	s, db := newStore(t)
	run := func(runID uint, nodes ...NodeOutput) {
		t.Helper()
		if _, err := s.RecordRunNodes(runID, 1, model.RunSuccess, nodes, nil); err != nil {
			t.Fatal(err)
		}
	}
	run(1, NodeOutput{NodeID: 10, Ran: true, Output: out(finding("h1", "tcp/22", "", "22"), finding("h2", "tcp/22", "", "22"))})

	// Nessuna uscita findings: il controllo non è avvenuto.
	run(2, NodeOutput{NodeID: 10, Ran: true, Output: plugincontract.Output{Data: map[string]any{"result": "host giù"}}})
	// Iterazione: h1 risponde senza più la porta, h2 è giù.
	run(3,
		NodeOutput{NodeID: 10, Ran: true, Output: out()},
		NodeOutput{NodeID: 10, Ran: true, Output: plugincontract.Output{}})
	var open int64
	db.Model(&model.Finding{}).Where("status = ?", model.FindingOpen).Count(&open)
	if open != 2 {
		t.Fatalf("finding aperti %d, attesi 2: un nodo che non ha guardato non deve risolvere", open)
	}
}

// TestFindingOrfanoSiRisolve: dopo il salvataggio del workflow i nodi hanno id
// nuovi; un finding del nodo vecchio si risolve con la regola per workflow.
func TestFindingOrfanoSiRisolve(t *testing.T) {
	s, db := newStore(t)
	if _, err := s.RecordRunNodes(1, 1, model.RunSuccess,
		[]NodeOutput{{NodeID: 10, Ran: true, Output: out(finding("h", "tcp/22", "", "22"))}}, []uint{10}); err != nil {
		t.Fatal(err)
	}
	// Il workflow è stato salvato: il nodo 10 ora è il nodo 11, e non vede più la porta.
	if _, err := s.RecordRunNodes(2, 1, model.RunSuccess,
		[]NodeOutput{{NodeID: 11, Ran: true, Output: out()}}, []uint{11}); err != nil {
		t.Fatal(err)
	}
	if f := byKey(t, db, "tcp/22"); f.Status != model.FindingResolved {
		t.Errorf("finding orfano %s, atteso resolved", f.Status)
	}
}
