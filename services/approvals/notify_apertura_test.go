package approvals

import (
	"context"
	"testing"
	"time"

	"go-va-continous-scanner/model"
	"go-va-continous-scanner/services/notifier"
	"go-va-continous-scanner/services/policy"
)

// TestNotificaAperturaUnaVolta: la notifica parte una volta per riga creata;
// una seconda ChiediPerPolicy con la stessa impronta non ne manda un'altra.
func TestNotificaAperturaUnaVolta(t *testing.T) {
	f := nuovoFinto()
	s := NuovoServizio(NewStore(dbPolicy(t)), nil)
	s.Notifica = f
	run := runDi(10, nil, policy.SoggettoPersona, "anna@example.com")
	r := RichiestaPolicy{Run: run, NodoID: 3, Titolo: "Policy: scan (nmap@so)", Motivo: "m", Regola: "db:5", Impronta: "h1"}

	es, err := s.ChiediPerPolicy(context.Background(), r)
	attesaDi(t, err)
	f.attendiSegnale(t)
	if f.nAperture() != 1 {
		t.Fatalf("attesa una notifica, ho %d", f.nAperture())
	}
	ap := f.aperture[0]
	if ap.ID != es.ID || ap.RunID != 10 || ap.WorkflowID != run.WorkflowID || ap.Regola != "db:5" {
		t.Fatalf("snapshot inatteso: %+v", ap)
	}

	// Stessa impronta: nessuna riga nuova, nessuna notifica nuova.
	if _, err := s.ChiediPerPolicy(context.Background(), r); err == nil {
		t.Fatal("attesa un'Attesa")
	}
	f.nessunAltroSegnale(t)
	if f.nAperture() != 1 {
		t.Fatalf("nessun doppione atteso, ho %d", f.nAperture())
	}

	// Impronta diversa: riga nuova, notifica nuova.
	g := r
	g.Impronta = "h2"
	if _, err := s.ChiediPerPolicy(context.Background(), g); err == nil {
		t.Fatal("attesa un'Attesa")
	}
	f.attendiSegnale(t)
	if f.nAperture() != 2 {
		t.Fatalf("attese due notifiche, ho %d", f.nAperture())
	}
}

// TestNotificaErroreNonFaFallire: un notifier che fallisce l'invio non fa
// fallire apriPerPolicy/ChiediPerPolicy: il run va comunque WAITING e la riga
// è creata.
func TestNotificaErroreNonFaFallire(t *testing.T) {
	// Notifier reale con config attiva ma destinazione irrisolvibile
	// (url_env non impostata): l'invio fallisce e viene solo loggato.
	n := notifier.Nuovo(func() (notifier.Config, error) {
		c := notifier.Config{Enabled: true, Channel: notifier.CanaleWebhook, URLEnv: "VAR_INESISTENTE_XYZ", OnOpen: true}
		c.Normalizza()
		return c, nil
	}, "")
	s := NuovoServizio(NewStore(dbPolicy(t)), nil)
	s.Notifica = n
	run := runDi(11, nil, policy.SoggettoPersona, "anna@example.com")
	r := RichiestaPolicy{Run: run, NodoID: 1, Titolo: "Policy: x", Motivo: "m", Regola: "db:1", Impronta: "h1"}

	es, err := s.ChiediPerPolicy(context.Background(), r)
	attesaDi(t, err)
	if es.ID == 0 || es.Stato != model.ApprovalPending {
		t.Fatalf("la richiesta deve essere creata e pending: %+v", es)
	}
	q, _ := s.Store.Get(es.ID)
	if q == nil || q.Status != model.ApprovalPending {
		t.Fatal("riga non creata nonostante l'errore di notifica")
	}
	// Lascia svolgere la goroutine di invio (che logga l'errore).
	time.Sleep(50 * time.Millisecond)
}

// TestNotificaSpentaNonInvia: senza notificatore non si invia nulla (no-op).
func TestNotificaSpentaNonInvia(t *testing.T) {
	s := NuovoServizio(NewStore(dbPolicy(t)), nil) // Notifica nil
	run := runDi(12, nil, policy.SoggettoPersona, "anna@example.com")
	r := RichiestaPolicy{Run: run, NodoID: 1, Titolo: "Policy: x", Motivo: "m", Regola: "db:1", Impronta: "h1"}
	if _, err := s.ChiediPerPolicy(context.Background(), r); err == nil {
		t.Fatal("attesa un'Attesa")
	}
	// Nessun panico, nessuna chiamata: il campo nil è un no-op.
}
