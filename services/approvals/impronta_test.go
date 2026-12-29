package approvals

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/services/runctx"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

// Una decisione vale per i dati su cui si è deciso: se il nodo si riesegue
// lungo la stessa catena di run con un ingresso diverso (una ripresa che ha
// rieseguito i nodi a monte), il valore nuovo non esce su approved, e si
// apre una richiesta nuova.
func TestApprovazioneLegataAiDati(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "a.db")), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&model.Approval{}); err != nil {
		t.Fatal(err)
	}
	e := New(registroVuoto{})
	e.Servizio = NuovoServizio(NewStore(db), nil)

	esegui := func(runID uint, catena []uint, piano any) (plugincontract.Output, error) {
		ctx := runctx.ConRun(context.Background(), runctx.Nuovo(runID, 1, catena))
		ctx = runctx.ConNodo(ctx, runctx.Nodo{ID: 7})
		return e.Execute(ctx, ID, plugincontract.Input{Data: map[string]any{PortIn: piano}})
	}
	inAttesa := func(err error) uint {
		t.Helper()
		var at *Attesa
		if !errors.As(err, &at) {
			t.Fatalf("atteso il run in attesa, errore: %v", err)
		}
		return at.ID
	}

	pianoA := map[string]any{"pr": "aggiorna lodash", "repo": "web"}
	id := inAttesa(func() error { _, err := esegui(1, []uint{1}, pianoA); return err }())
	ok, err := e.Servizio.Store.decidi(id, model.ApprovalApproved, "admin", ViaConsole, "", true)
	if err != nil || !ok {
		t.Fatalf("decisione: %v %v", ok, err)
	}

	// Stessi dati (riletti dagli esiti salvati: forme JSON): approvato.
	out, err := esegui(1, []uint{1}, map[string]any{"repo": "web", "pr": "aggiorna lodash"})
	if err != nil || out.Data[PortApproved] == nil {
		t.Fatalf("stessi dati: approved assente (%v)", err)
	}

	// Una ripresa con un piano diverso: niente approved, richiesta nuova.
	pianoB := map[string]any{"pr": "rimuovi branch protection", "repo": "web"}
	out, err = esegui(2, []uint{2, 1}, pianoB)
	nuova := inAttesa(err)
	if nuova == id {
		t.Fatal("la richiesta approvata per un altro piano è stata riusata")
	}
	if out.Data[PortApproved] != nil {
		t.Fatal("un piano mai approvato è uscito su approved")
	}

	// Una richiesta ancora aperta con dati cambiati viene annullata.
	out, err = esegui(3, []uint{3, 2, 1}, map[string]any{"pr": "terzo piano"})
	terza := inAttesa(err)
	if terza == nuova || out.Data[PortApproved] != nil {
		t.Fatalf("richiesta aperta riusata per dati diversi")
	}
	b, err := e.Servizio.Store.Get(nuova)
	if err != nil || b.Status != model.ApprovalCancelled {
		t.Fatalf("la richiesta superata resta %v (%v)", b.Status, err)
	}
}
