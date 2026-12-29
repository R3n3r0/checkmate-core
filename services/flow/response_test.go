package flow

import (
	"encoding/json"
	"strings"
	"testing"

	"go-va-continous-scanner/model"
	"go-va-continous-scanner/services/runctx"
)

// TestRisposteConListeVuote: un workflow senza nodi né collegamenti, e un run
// senza nodi eseguiti, rispondono con liste vuote e non con null. Con null la
// console non riusciva ad aprire il workflow.
func TestRisposteConListeVuote(t *testing.T) {
	wf, _ := json.Marshal(toWorkflowResponse(&model.Workflow{Name: "x"}))
	if !strings.Contains(string(wf), `"nodes":[]`) || !strings.Contains(string(wf), `"edges":[]`) {
		t.Errorf("workflow: %s", wf)
	}
	run, _ := json.Marshal(toRunResponse(&model.WorkflowRun{}))
	if !strings.Contains(string(run), `"node_runs":[]`) {
		t.Errorf("run: %s", run)
	}
}

// TestRunResponseIngaggio: toRunResponse espone l'ingaggio del run letto dal
// Lancio salvato, così la console può mostrare il perimetro e segnalare un
// ingaggio modificato dopo il lancio. Un run non legato (o salvato prima del
// campo) non porta l'ingaggio: i campi restano a 0 e omitempty li toglie.
func TestRunResponseIngaggio(t *testing.T) {
	legato := toRunResponse(&model.WorkflowRun{
		Lancio: codificaLancio(runctx.Lancio{IngaggioID: 7, IngaggioVersione: 3}),
	})
	if legato.IngaggioID != 7 || legato.IngaggioVersione != 3 {
		t.Fatalf("run legato: IngaggioID=%d IngaggioVersione=%d, voglio 7/3", legato.IngaggioID, legato.IngaggioVersione)
	}

	nonLegato := toRunResponse(&model.WorkflowRun{})
	if nonLegato.IngaggioID != 0 || nonLegato.IngaggioVersione != 0 {
		t.Fatalf("run non legato: IngaggioID=%d IngaggioVersione=%d, voglio 0/0", nonLegato.IngaggioID, nonLegato.IngaggioVersione)
	}
	b, _ := json.Marshal(nonLegato)
	if strings.Contains(string(b), "ingaggio_id") {
		t.Errorf("run non legato: ingaggio_id non deve comparire nel JSON: %s", b)
	}
}
