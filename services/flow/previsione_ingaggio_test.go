package flow

import (
	"errors"
	"strings"
	"testing"

	"go-va-continous-scanner/services/policy"
	"go-va-continous-scanner/services/runctx"
)

// ingaggiRotti è un resolver di ingaggi che non legge nulla: simula lo store
// muto o un ingaggio non attivo/malformato.
type ingaggiRotti struct{}

func (ingaggiRotti) Ingaggio(uint) (*policy.Ingaggio, error) { return nil, errors.New("store muto") }

// TestPrevisioneIngaggioNonLeggibile: SpiegaPolicy con un ingaggio legato che
// non si legge è fail-closed come il lancio (decidiNodoConBersagli): ogni nodo
// è negato con la regola "ingaggio:<id>" e un motivo che dice fail-closed. La
// previsione senza ingaggio (IngaggioID 0) non cambia.
func TestPrevisioneIngaggioNonLeggibile(t *testing.T) {
	a := nuovoAmbienteAppr(t)
	wf := a.unNodo(t, `{"host":"10.0.0.5"}`)

	// Senza ingaggio: non si tocca il resolver, la previsione è quella di prima.
	base, err := a.s.SpiegaPolicy(wf.ID, runctx.Lancio{Origine: policy.OrigineManuale})
	if err != nil {
		t.Fatal(err)
	}
	if len(base.Items) != 1 || base.Items[0].Esito == string(policy.EsitoNega) {
		t.Fatalf("senza ingaggio non deve negare: %+v", base.Items)
	}

	// Con un ingaggio legato ma non leggibile: nodo negato, fail-closed.
	a.s.UsaIngaggi(ingaggiRotti{})
	p, err := a.s.SpiegaPolicy(wf.ID, runctx.Lancio{Origine: policy.OrigineManuale, IngaggioID: 7})
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Items) != 1 {
		t.Fatalf("un nodo, ho %d", len(p.Items))
	}
	it := p.Items[0]
	if it.Esito != string(policy.EsitoNega) || !strings.HasPrefix(it.Regola, policy.PrefissoRegolaIngaggio) || !strings.Contains(it.Motivo, "fail-closed") {
		t.Fatalf("fail-closed: %+v", it)
	}
}
