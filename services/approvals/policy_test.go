package approvals

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"go-va-continous-scanner/model"
	"go-va-continous-scanner/services/policy"
	"go-va-continous-scanner/services/runctx"

	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

func dbPolicy(t *testing.T) *gorm.DB {
	t.Helper()
	db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "p.db")), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.Approval{}, &model.NodeRun{}); err != nil {
		t.Fatal(err)
	}
	return db
}

func runDi(id uint, catena []uint, tipo, nome string) runctx.Run {
	r := runctx.Nuovo(id, 1, catena)
	r.Lancio = runctx.Lancio{Soggetto: policy.Soggetto{Tipo: tipo, Nome: nome}}
	return r
}

func attesaDi(t *testing.T, err error) *Attesa {
	t.Helper()
	var a *Attesa
	if !errors.As(err, &a) {
		t.Fatalf("attesa un'Attesa, errore %v", err)
	}
	if !a.AttesaNeiCicli() || !a.InAttesa() {
		t.Fatal("l'attesa della policy vale nei cicli")
	}
	return a
}

// TestChiediPerPolicy: la richiesta si apre una volta per run, nodo, giro e
// impronta; con un'impronta diversa la vecchia aperta si annulla; una
// ripresa annulla quelle aperte dei run che riprende e chiede di nuovo.
func TestChiediPerPolicy(t *testing.T) {
	s := NuovoServizio(NewStore(dbPolicy(t)), nil)
	run := runDi(10, nil, policy.SoggettoPersona, "Anna@Example.com")
	r := RichiestaPolicy{Run: run, NodoID: 3, Titolo: "Policy: scan", Motivo: "m", Regola: "db:5", Impronta: "h1", Riassunto: strings.Repeat("é", maxRiassunto)}

	es, err := s.ChiediPerPolicy(context.Background(), r)
	a := attesaDi(t, err)
	if es.ID == 0 || es.ID != a.ID || es.Stato != model.ApprovalPending {
		t.Fatalf("prima richiesta: %+v", es)
	}
	q, _ := s.Store.Get(es.ID)
	if q.Kind != model.ApprovalKindPolicy || q.RequestedBy != "persona:sub=Anna@Example.com;email=anna@example.com" || q.SignedLinks || q.OnTimeout != ScadenzaFallisce ||
		len(q.Summary) > maxRiassunto+len("…") || !strings.HasSuffix(q.Summary, "…") || q.ExpiresAt.Sub(time.Now()) < ScadenzaPolicy-time.Minute {
		t.Fatalf("richiesta: %+v", q)
	}

	// Stessa impronta: la stessa richiesta. Un altro giro: un'altra.
	es2, err := s.ChiediPerPolicy(context.Background(), r)
	if attesaDi(t, err); es2.ID != es.ID {
		t.Fatal("stessa richiesta riaperta")
	}
	g := r
	g.Iterazione = "1"
	es3, err := s.ChiediPerPolicy(context.Background(), g)
	if attesaDi(t, err); es3.ID == es.ID {
		t.Fatal("un altro giro ha la sua richiesta")
	}

	// Impronta diversa: la vecchia si annulla, se ne apre una nuova.
	h2 := r
	h2.Impronta = "h2"
	es4, err := s.ChiediPerPolicy(context.Background(), h2)
	if attesaDi(t, err); es4.ID == es.ID {
		t.Fatal("impronta cambiata: richiesta riusata")
	}
	if q, _ := s.Store.Get(es.ID); q.Status != model.ApprovalCancelled {
		t.Fatalf("la vecchia resta %s", q.Status)
	}

	// Approvata: esito approved, senza errore; rifiutata: errore.
	if ok, err := s.Store.decidi(es4.ID, model.ApprovalApproved, "bea", ViaConsole, "", true); !ok || err != nil {
		t.Fatal(ok, err)
	}
	if es, err := s.ChiediPerPolicy(context.Background(), h2); err != nil || es.Stato != model.ApprovalApproved || es.DecisaDa != "bea" {
		t.Fatalf("approvata: %+v %v", es, err)
	}
	// Oltre ValiditaPolicy da decided_at l'approvazione non vale più: se ne
	// apre una nuova, la vecchia resta approvata. Appena dentro vale ancora.
	q4, _ := s.Store.Get(es4.ID)
	deciso := *q4.DecidedAt
	s.now = func() time.Time { return deciso.Add(ValiditaPolicy - time.Minute) }
	if es, err := s.ChiediPerPolicy(context.Background(), h2); err != nil || es.ID != es4.ID {
		t.Fatalf("approvata da meno di %v: %+v %v", ValiditaPolicy, es, err)
	}
	s.now = func() time.Time { return deciso.Add(ValiditaPolicy + time.Minute) }
	esV, err := s.ChiediPerPolicy(context.Background(), h2)
	if attesaDi(t, err); esV.ID == es4.ID || esV.Stato != model.ApprovalPending {
		t.Fatalf("approvata da più di %v: %+v", ValiditaPolicy, esV)
	}
	if q, _ := s.Store.Get(es4.ID); q.Status != model.ApprovalApproved {
		t.Fatalf("la vecchia approvata diventa %s", q.Status)
	}
	if es, err := s.ChiediPerPolicy(context.Background(), h2); es.ID != esV.ID {
		t.Fatalf("la nuova richiesta non si ritrova: %+v %v", es, err)
	}
	s.now = func() time.Time { return time.Now().UTC() }

	if ok, err := s.Store.decidi(es3.ID, model.ApprovalRejected, "bea", ViaConsole, "no", true); !ok || err != nil {
		t.Fatal(ok, err)
	}
	if _, err := s.ChiediPerPolicy(context.Background(), g); err == nil || !strings.Contains(err.Error(), "rifiutata da bea: no") {
		t.Fatalf("rifiutata: %v", err)
	}

	// Una ripresa (run 11 che riprende 10): la richiesta approvata del run
	// 10 non vale, quella aperta si annulla, e se ne apre una nuova.
	aperta := r
	aperta.NodoID = 4
	esA, _ := s.ChiediPerPolicy(context.Background(), aperta)
	ripresa := aperta
	ripresa.Run = runDi(11, []uint{11, 10}, policy.SoggettoPersona, "bea@example.com")
	esR, err := s.ChiediPerPolicy(context.Background(), ripresa)
	if attesaDi(t, err); esR.ID == esA.ID {
		t.Fatal("la ripresa riusa la richiesta del run ripreso")
	}
	if q, _ := s.Store.Get(esA.ID); q.Status != model.ApprovalCancelled {
		t.Fatalf("la richiesta del run ripreso resta %s", q.Status)
	}
	h2r := h2
	h2r.Run = ripresa.Run
	if _, err := s.ChiediPerPolicy(context.Background(), h2r); err == nil {
		t.Fatal("l'approvazione del run ripreso vale per la ripresa")
	}

	// Annulla: la policy non la chiede più.
	if err := s.AnnullaPerPolicy(11, 4, "", "tolta"); err != nil {
		t.Fatal(err)
	}
	if q, _ := s.Store.Get(esR.ID); q.Status != model.ApprovalCancelled || q.Comment != "tolta" {
		t.Fatalf("annullata: %+v", q)
	}
	// Scaduta: il nodo fallisce.
	sc := r
	sc.NodoID, sc.Impronta = 9, "hs"
	esS, _ := s.ChiediPerPolicy(context.Background(), sc)
	s.now = func() time.Time { return time.Now().UTC().Add(ScadenzaPolicy + time.Hour) }
	if _, err := s.ChiediPerPolicy(context.Background(), sc); err == nil || !strings.Contains(err.Error(), "scaduta") {
		t.Fatalf("scaduta: %v", err)
	}
	if q, _ := s.Store.Get(esS.ID); q.Status != model.ApprovalExpired {
		t.Fatalf("stato dopo la scadenza: %s", q.Status)
	}
}
