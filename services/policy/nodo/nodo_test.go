package nodo

import (
	"context"
	"reflect"
	"strings"
	"testing"
	"time"

	"go-va-continous-scanner/services/policy"
	"go-va-continous-scanner/services/runctx"
)

// TestRichiesta: con un run nel contesto workflow, team, soggetto e
// origine vengono dal run, e Chiamata.Origine prende il posto di quella
// del lancio; senza run restano quelli della chiamata.
func TestRichiesta(t *testing.T) {
	rc := runctx.Nuovo(7, 3, nil)
	rc.Team = "rosso"
	rc.Lancio = runctx.Lancio{Soggetto: policy.Soggetto{Tipo: policy.SoggettoPersona, Nome: "anna"}, Origine: policy.OrigineManuale}
	ctx := runctx.ConRun(context.Background(), rc)

	r := Richiesta(ctx, Chiamata{WorkflowID: 99, NodoID: 4, PluginID: "p@so", Config: []byte(`{"key_env":"S"}`)})
	if r.WorkflowID != 3 || r.WorkflowTeam != "rosso" || r.Soggetto.Nome != "anna" || r.Origine != policy.OrigineManuale {
		t.Fatalf("richiesta dal run: %+v", r)
	}
	if r.NodoID != 4 || r.PluginID != "p@so" || !reflect.DeepEqual(r.Segreti, []string{"S"}) || len(r.Effetti) != 3 || r.Quando.IsZero() {
		t.Fatalf("richiesta della chiamata: %+v", r)
	}
	if r := Richiesta(ctx, Chiamata{Origine: policy.OrigineAgente}); r.Origine != policy.OrigineAgente || r.Soggetto.Nome != "anna" {
		t.Fatalf("origine dell'agente: %+v", r)
	}
	if r := Richiesta(context.Background(), Chiamata{WorkflowID: 99}); r.WorkflowID != 99 || r.WorkflowTeam != "" || r.Soggetto != (policy.Soggetto{}) {
		t.Fatalf("senza run: %+v", r)
	}
}

// TestRichiestaOra: l'ora della chiamata diventa Quando, in UTC; zero è
// adesso.
func TestRichiestaOra(t *testing.T) {
	roma := time.FixedZone("CET", 3600)
	ora := time.Date(2026, 11, 30, 10, 0, 0, 0, roma)
	r := Richiesta(context.Background(), Chiamata{Ora: ora})
	if !r.Quando.Equal(ora) || r.Quando.Location() != time.UTC {
		t.Fatalf("Quando %v, atteso %v in UTC", r.Quando, ora)
	}
	prima := time.Now()
	r = Richiesta(context.Background(), Chiamata{})
	if r.Quando.Before(prima) || r.Quando.After(time.Now()) {
		t.Fatalf("Quando %v non è adesso", r.Quando)
	}
}

// TestMotivoConTetto: il motivo cambia solo se qualche bersaglio è rimasto
// fuori.
func TestMotivoConTetto(t *testing.T) {
	if got := MotivoConTetto("m", 0, false); got != "m" {
		t.Fatalf("senza tetto: %q", got)
	}
	if got := MotivoConTetto("m", 3, true); !strings.HasPrefix(got, "m (3 bersagli oltre il tetto di 1000") || !strings.Contains(got, "forse altri") {
		t.Fatalf("con tetto: %q", got)
	}
	if got := MotivoConTetto("m", 0, true); !strings.HasPrefix(got, "m (raccolta dei bersagli fermata") {
		t.Fatalf("raccolta fermata: %q", got)
	}
	if Incompleti(0, false) || !Incompleti(1, false) || !Incompleti(0, true) {
		t.Fatal("Incompleti")
	}
}
