package nlbuilder

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/pluginhost"
	"go-va-continous-scanner/services/flow"
)

func TestBozzaRiparaBersaglioInventato(t *testing.T) {
	sbagliata := valida()
	sbagliata["nodes"].([]any)[0].(map[string]any)["config_json"] = `{"domain":"esempio.com"}`
	ep := &endpoint{risposte: []func(http.ResponseWriter, map[string]any){contenuto(sbagliata), contenuto(valida())}}
	bz, err := costruttore(t, ep).Proponi(context.Background(), richiesta)
	if err != nil {
		t.Fatal(err)
	}
	if !bz.Valid || bz.Rounds != 2 {
		t.Fatalf("attesa una riparazione riuscita: %+v", bz)
	}
	// La seconda richiesta riporta l'errore del validatore.
	msgs, _ := json.Marshal(ep.ricevute[1]["messages"])
	if !strings.Contains(string(msgs), "esempio.com") || !strings.Contains(string(msgs), "non compare nella richiesta") {
		t.Fatalf("riparazione senza l'errore: %s", msgs)
	}
}

func TestBozzaNonValidaDopoLeRiparazioni(t *testing.T) {
	// Segreto in chiaro, tipi incompatibili: il modello non corregge mai.
	v := valida()
	v["nodes"].([]any)[2].(map[string]any)["config_json"] = `{"channel":"slack","webhook_url":"https://hooks.slack.com/services/T000/B000/XXXX"}`
	ep := &endpoint{}
	for i := 0; i <= MaxRiparazioni; i++ {
		ep.risposte = append(ep.risposte, contenuto(v))
	}
	bz, err := costruttore(t, ep).Proponi(context.Background(), richiesta)
	if err != nil {
		t.Fatal(err)
	}
	if bz.Valid || bz.Rounds != MaxRiparazioni+1 || len(ep.ricevute) != MaxRiparazioni+1 {
		t.Fatalf("attesa bozza non valida dopo %d round: valid %v rounds %d", MaxRiparazioni+1, bz.Valid, bz.Rounds)
	}
	if !strings.Contains(strings.Join(bz.Errors, " "), "webhook_url") {
		t.Fatalf("errori: %v", bz.Errors)
	}
}

func TestBozzaValidatoreDelFlow(t *testing.T) {
	casi := map[string]func(map[string]any){
		"tipi incompatibili": func(v map[string]any) {
			v["edges"] = []any{edge("n1", "hosts", "n2", "hosts"), edge("n1", "hosts", "n3", "findings")}
		},
		"ingresso scollegato": func(v map[string]any) {
			v["edges"] = []any{edge("n2", "findings", "n3", "findings")}
		},
		"ciclo": func(v map[string]any) {
			v["nodes"] = append(v["nodes"].([]any), nodo("n4", "port-scan@subprocess", `{}`))
			v["edges"] = []any{edge("n1", "hosts", "n2", "hosts"), edge("n2", "findings", "n3", "findings")}
			// port-scan non ha un'uscita hosts: il ciclo vero si fa con due
			// nodi che si alimentano a vicenda su porte esistenti.
		},
		"plugin inesistente": func(v map[string]any) {
			v["nodes"].([]any)[1].(map[string]any)["plugin_id"] = "exploit-x@subprocess"
		},
		"cron troppo frequente": func(v map[string]any) { v["cron"] = "@every 5s" },
		"config non oggetto":    func(v map[string]any) { v["nodes"].([]any)[1].(map[string]any)["config_json"] = `[1,2]` },
	}
	for nome, guasta := range casi {
		t.Run(nome, func(t *testing.T) {
			v := valida()
			guasta(v)
			ep := &endpoint{}
			for i := 0; i <= MaxRiparazioni; i++ {
				ep.risposte = append(ep.risposte, contenuto(v))
			}
			bz, err := costruttore(t, ep).Proponi(context.Background(), richiesta)
			if err != nil {
				t.Fatal(err)
			}
			if nome == "ciclo" {
				// n4 ha l'ingresso hosts scollegato: il validatore lo dice.
				if bz.Valid {
					t.Fatal("bozza con ingresso scollegato accettata")
				}
				return
			}
			if bz.Valid || len(bz.Errors) == 0 {
				t.Fatalf("bozza accettata: %+v", bz)
			}
		})
	}
}

func TestValidaBozzaCiclo(t *testing.T) {
	r := pluginhost.NewRegistry()
	_, _ = r.Register(finto{plugincontract.Manifest{Name: "anello",
		Inputs:  []plugincontract.Port{{Name: "in", Type: "any"}},
		Outputs: []plugincontract.Port{{Name: "out", Type: "any"}}}})
	svc := flow.NewService(nil, r)
	req := &dto.WorkflowCreateRequest{Name: "c", Nodes: []dto.NodeCreateDTO{
		{Key: "a", Name: "a", PluginID: "anello@subprocess"}, {Key: "b", Name: "b", PluginID: "anello@subprocess"},
	}, Edges: []dto.EdgeCreateDTO{{FromKey: "a", FromPort: "out", ToKey: "b", ToPort: "in"}, {FromKey: "b", FromPort: "out", ToKey: "a", ToPort: "in"}}}
	if err := svc.ValidaBozza(req); err == nil || !strings.Contains(err.Error(), "ciclo") {
		t.Fatalf("ciclo non rilevato: %v", err)
	}
	req.Edges = req.Edges[:1]
	if err := svc.ValidaBozza(req); err != nil {
		t.Fatalf("DAG rifiutato: %v", err)
	}
	req.Nodes[1].Key = "a"
	if err := svc.ValidaBozza(req); err == nil {
		t.Fatal("chiave duplicata accettata")
	}
}
