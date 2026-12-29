package approvals

import (
	"testing"
	"time"

	"go-va-continous-scanner/model"
)

// TestPromemoriaUnaVolta: il controllo periodico manda un solo promemoria per
// una richiesta vicina alla scadenza; un secondo giro non ne manda altri; il
// gate (kind="") e le richieste già decise non ricevono promemoria.
func TestPromemoriaUnaVolta(t *testing.T) {
	f := nuovoFinto()
	f.anticipo = time.Hour
	f.promAttivo = true
	db := dbPolicy(t)
	s := NuovoServizio(NewStore(db), nil)
	s.Notifica = f
	ora := s.now()

	// Richiesta policy pending, scade fra 30 minuti: dentro la finestra.
	vicina := &model.Approval{
		WorkflowID: 3, RunID: 20, OriginRunID: 20, NodeID: 1,
		Kind: model.ApprovalKindPolicy, Status: model.ApprovalPending,
		Title: "Policy: vicina", Rule: "db:1", ApproverRole: model.RoleOperator, OnTimeout: ScadenzaFallisce,
		ExpiresAt: ora.Add(30 * time.Minute), CreatedAt: ora, UpdatedAt: ora,
	}
	// Richiesta policy che scade fra 3 ore: fuori finestra.
	lontana := &model.Approval{
		WorkflowID: 3, RunID: 21, OriginRunID: 21, NodeID: 1,
		Kind: model.ApprovalKindPolicy, Status: model.ApprovalPending,
		Title: "Policy: lontana", Rule: "db:1", ApproverRole: model.RoleOperator, OnTimeout: ScadenzaFallisce,
		ExpiresAt: ora.Add(3 * time.Hour), CreatedAt: ora, UpdatedAt: ora,
	}
	// Gate (kind=""), vicina: non deve ricevere promemoria.
	gate := &model.Approval{
		WorkflowID: 3, RunID: 22, OriginRunID: 22, NodeID: 1,
		Kind: "", Status: model.ApprovalPending,
		Title: "Gate", ApproverRole: model.RoleOperator, OnTimeout: ScadenzaFallisce,
		ExpiresAt: ora.Add(20 * time.Minute), CreatedAt: ora, UpdatedAt: ora,
	}
	// Policy già approvata: ignorata.
	decisa := &model.Approval{
		WorkflowID: 3, RunID: 23, OriginRunID: 23, NodeID: 1,
		Kind: model.ApprovalKindPolicy, Status: model.ApprovalApproved,
		Title: "Policy: decisa", Rule: "db:1", ApproverRole: model.RoleOperator, OnTimeout: ScadenzaFallisce,
		ExpiresAt: ora.Add(20 * time.Minute), CreatedAt: ora, UpdatedAt: ora,
	}
	for _, a := range []*model.Approval{vicina, lontana, gate, decisa} {
		if err := s.Store.crea(a); err != nil {
			t.Fatal(err)
		}
	}

	s.promemoriaPolicy()
	f.attendiSegnale(t)
	if f.nPromemoria() != 1 {
		t.Fatalf("atteso un solo promemoria, ho %d", f.nPromemoria())
	}
	if f.promemoria[0].ID != vicina.ID {
		t.Fatalf("promemoria per la richiesta sbagliata: %d", f.promemoria[0].ID)
	}
	// Il flag è stato segnato.
	q, _ := s.Store.Get(vicina.ID)
	if q.PromemoriaPolicyInviatoAt == nil {
		t.Fatal("il flag del promemoria deve essere impostato")
	}

	// Secondo giro: nessun doppione.
	s.promemoriaPolicy()
	f.nessunAltroSegnale(t)
	if f.nPromemoria() != 1 {
		t.Fatalf("nessun doppione atteso, ho %d", f.nPromemoria())
	}
}

// TestPromemoriaSpento: con i promemoria spenti non si seleziona nulla.
func TestPromemoriaSpento(t *testing.T) {
	f := nuovoFinto()
	f.promAttivo = false
	s := NuovoServizio(NewStore(dbPolicy(t)), nil)
	s.Notifica = f
	ora := s.now()
	a := &model.Approval{
		WorkflowID: 3, RunID: 30, OriginRunID: 30, NodeID: 1,
		Kind: model.ApprovalKindPolicy, Status: model.ApprovalPending,
		Title: "Policy", Rule: "db:1", ApproverRole: model.RoleOperator, OnTimeout: ScadenzaFallisce,
		ExpiresAt: ora.Add(10 * time.Minute), CreatedAt: ora, UpdatedAt: ora,
	}
	require := a
	if err := s.Store.crea(require); err != nil {
		t.Fatal(err)
	}
	s.promemoriaPolicy()
	f.nessunAltroSegnale(t)
	if f.nPromemoria() != 0 {
		t.Fatalf("nessun promemoria atteso, ho %d", f.nPromemoria())
	}
}
