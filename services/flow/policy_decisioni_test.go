package flow

import (
	"context"
	"encoding/json"
	"testing"

	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/services/policy"
)

// TestDecisioneNeiGiri: ogni giro di un ciclo ha la sua decisione nel suo
// NodeRun, anche quando la policy lo nega.
func TestDecisioneNeiGiri(t *testing.T) {
	t.Setenv(policy.EnvSegretiTeam, "S@a")
	s, _, db := servizioStato(t)
	team := "b"
	wf, err := s.Create(&dto.WorkflowCreateRequest{Name: "giri", Team: &team,
		Nodes: []dto.NodeCreateDTO{
			{Key: "i", Name: "i", PluginID: "iter@so"},
			{Key: "c", Name: "c", PluginID: "cieco@so", Config: json.RawMessage(`{"key_env":"S"}`)},
		},
		Edges: []dto.EdgeCreateDTO{{FromKey: "i", FromPort: "out", ToKey: "c", ToPort: "in"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	r, err := s.Run(context.Background(), wf.ID)
	if err != nil {
		t.Fatal(err)
	}
	var righe []model.NodeRun
	if err := db.Where("run_id = ?", r.ID).Order("id").Find(&righe).Error; err != nil {
		t.Fatal(err)
	}
	giri := map[string]*dto.PolicyDecision{}
	for _, nr := range righe {
		d := decisioneSalvata(nr.Policy)
		if d == nil {
			t.Fatalf("NodeRun %d/%q senza decisione: %+v", nr.NodeID, nr.Iterazione, nr)
		}
		if nr.NodeID == wf.Nodes[0].ID {
			if d.Esito != "consenti" {
				t.Fatalf("iteratore: %+v", d)
			}
			continue
		}
		if nr.Status != model.RunFailed || d.Esito != "nega" || d.Motivo != nr.Error {
			t.Fatalf("giro %q: %s %+v (errore %q)", nr.Iterazione, nr.Status, d, nr.Error)
		}
		giri[nr.Iterazione] = d
	}
	if len(giri) != 2 || giri["0"] == nil || giri["1"] == nil {
		t.Fatalf("giri con decisione: %v", giri)
	}
}

// TestDecisioneNonRiusata: un nodo riusato da una ripresa non porta la
// decisione del run ripreso; uno che prosegue dopo una pausa tiene la sua.
func TestDecisioneNonRiusata(t *testing.T) {
	dec := `{"esito":"consenti","regola":"compatibilita","motivo":"m"}`
	if row := nodeRunDi(1, NodeResult{NodeID: 2, Status: model.RunSuccess, Riusato: true, Policy: dec}); row.Policy != "" {
		t.Fatalf("riusato con decisione: %q", row.Policy)
	}
	if row := nodeRunDi(1, NodeResult{NodeID: 2, Status: model.RunSuccess, Policy: dec}); row.Policy != dec {
		t.Fatalf("decisione persa: %q", row.Policy)
	}
	if r, ok := risultatoSalvato(model.NodeRun{NodeID: 2, Status: model.RunFailed, Policy: dec}); !ok || r.Policy != dec {
		t.Fatalf("decisione non riletta: %+v", r)
	}
	risultati := []NodeResult{{NodeID: 2, Status: model.RunSuccess, Riusato: true}}
	propriEsiti(risultati, []NodeResult{{NodeID: 2, Status: model.RunSuccess, Policy: dec}})
	if risultati[0].Riusato || risultati[0].Policy != dec {
		t.Fatalf("prosecuzione: %+v", risultati[0])
	}
	if decisioneSalvata("") != nil || decisioneSalvata("{") != nil {
		t.Fatal("decisione vuota o illeggibile")
	}
}
