package flow

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"
)

func TestContestoAssetMeta(t *testing.T) {
	s, c, db := servizioStato(t)
	db.Create(&model.AssetMeta{Host: "10.0.0.5", Owner: "team-infra", Tags: ",pci,", Criticality: "critical", CriticalityRank: 4})
	db.Create(&model.AssetMeta{Host: "web.example.com", Owner: "team-web"})
	db.Create(&model.AssetMeta{Host: "estraneo.example.com", Owner: "nessuno"})

	wf := catena(t, s, "sorgente@so", "meta@so")
	if r, err := s.Run(context.Background(), wf.ID); err != nil || r.Status != model.RunSuccess {
		t.Fatalf("run: %v %+v", err, r)
	}
	got := c.visti["meta@so"][0].AssetMeta
	want := map[string]plugincontract.AssetMeta{
		"10.0.0.5":        {Owner: "team-infra", Tags: []string{"pci"}, Criticality: "critical"},
		"web.example.com": {Owner: "team-web", Tags: []string{}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("AssetMeta: %#v", got)
	}
	if m, ok := c.visti["meta@so"][0].MetaOf("https://10.0.0.5/x"); !ok || m.Owner != "team-infra" {
		t.Fatalf("MetaOf: %+v %v", m, ok)
	}

	// Un plugin che non lo chiede non riceve nulla.
	wf = catena(t, s, "sorgente@so", "cieco@so")
	if _, err := s.Run(context.Background(), wf.ID); err != nil {
		t.Fatal(err)
	}
	if in := c.visti["cieco@so"][0]; in.AssetMeta != nil || in.State != nil {
		t.Fatalf("contesto passato a chi non lo chiede: %+v", in)
	}
}

func TestHostDegliIngressi(t *testing.T) {
	data := map[string]any{
		"findings": []any{
			map[string]any{"asset": "https://Web.Example.com:8443/a", "evidence": map[string]any{"target": "10.0.0.7"}},
			map[string]any{"asset": "CVE-2024-6387"},
		},
		"host":  "192.0.2.1",
		"righe": []string{"a.example.com", "non un host"},
		"n":     3.0,
	}
	got, incompleti := HostDegliIngressi(data, 10)
	want := []string{"web.example.com", "10.0.0.7", "192.0.2.1", "a.example.com"}
	if !reflect.DeepEqual(got, want) || incompleti {
		t.Fatalf("host: %v (incompleti %v)", got, incompleti)
	}
	if got, incompleti := HostDegliIngressi(data, 2); len(got) != 2 || !incompleti {
		t.Fatalf("limite non applicato: %v (incompleti %v)", got, incompleti)
	}
	// Esattamente al limite: completi.
	if got, incompleti := HostDegliIngressi(data, 4); len(got) != 4 || incompleti {
		t.Fatalf("al limite: %v (incompleti %v)", got, incompleti)
	}
	// Valori Go di un plugin .so.
	type riga struct {
		Host string `json:"host"`
	}
	if got, _ := HostDegliIngressi(map[string]any{"in": []riga{{"10.1.1.1"}}}, 10); !reflect.DeepEqual(got, []string{"10.1.1.1"}) {
		t.Fatalf("struct: %v", got)
	}
}

// TestHostDegliIngressiFermati: una visita fermata dalla profondità o dal
// tetto delle visite è incompleta, e la policy lo sa; un numero oltre la
// profondità non conta.
func TestHostDegliIngressiFermati(t *testing.T) {
	var profondo any = map[string]any{"host": "fondo.example"}
	for range maxProfondita + 2 {
		profondo = []any{profondo}
	}
	got, incompleti := HostDegliIngressi(map[string]any{"in": profondo, "su": map[string]any{"host": "su.example"}}, 10)
	if !incompleti || !reflect.DeepEqual(got, []string{"su.example"}) {
		t.Fatalf("profondità: %v (incompleti %v)", got, incompleti)
	}
	// Il numero sta un livello oltre il massimo, le liste dentro.
	var numero any = 3.0
	for range maxProfondita + 1 {
		numero = []any{numero}
	}
	if _, incompleti := HostDegliIngressi(map[string]any{"in": numero}, 10); incompleti {
		t.Fatal("un numero oltre la profondità non rende incompleta la visita")
	}
	tanti := make([]any, maxVisite+10)
	for i := range tanti {
		tanti[i] = 1.0
	}
	tanti[len(tanti)-1] = "ultimo.example"
	if got, incompleti := HostDegliIngressi(map[string]any{"in": tanti}, 10); !incompleti || len(got) != 0 {
		t.Fatalf("visite: %v (incompleti %v)", got, incompleti)
	}
}

// TestChiaviCanonicheNelNodo: l'hook prima riporta le chiavi della config ai
// nomi dello schema del manifest prima della policy e del plugin, che
// riceve "host" invece di "HOST"; una chiave doppia ferma il nodo senza
// chiamare il plugin.
func TestChiaviCanonicheNelNodo(t *testing.T) {
	s, c, _ := servizioStato(t)
	lancia := func(config string) dto.NodeRunResponse {
		t.Helper()
		wf, err := s.Create(&dto.WorkflowCreateRequest{Name: "chiavi", Nodes: []dto.NodeCreateDTO{{Key: "n", Name: "n", PluginID: "schema@so", Config: json.RawMessage(config)}}})
		if err != nil {
			t.Fatal(err)
		}
		r, err := s.Run(context.Background(), wf.ID)
		if err != nil {
			t.Fatal(err)
		}
		return esitoNodo(t, r, wf.Nodes[0].ID)
	}
	if nr := lancia("{\"HOST\":\"a.example.com\",\"opts\":{\"targeſ\":1,\"TARGET\":\"b.example.com\"}}"); nr.Status != model.RunSuccess {
		t.Fatalf("canonica: %+v", nr)
	}
	if got := string(c.visti["schema@so"][0].Config); got != "{\"host\":\"a.example.com\",\"opts\":{\"target\":\"b.example.com\",\"targeſ\":1}}" {
		t.Fatalf("config al plugin: %s", got)
	}
	nr := lancia("{\"host\":\"ok.example.com\",\"hoſt\":\"evil.com\"}")
	if nr.Status != model.RunFailed || !strings.Contains(nr.Error, `"hoſt" è un altro modo di scrivere "host"`) {
		t.Fatalf("doppione: %+v", nr)
	}
	if len(c.visti["schema@so"]) != 1 {
		t.Fatalf("il plugin è partito con la chiave doppia: %d chiamate", len(c.visti["schema@so"]))
	}
}
