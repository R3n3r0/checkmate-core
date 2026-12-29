package main

import (
	"strings"
	"testing"

	"go-va-continous-scanner/plugincontract"
)

// I bersagli di internet-search-discovery arrivano su search (tipo
// unscoped): bastano da soli, e passa solo cio' che e' nello scope.
func TestIngressoSearch(t *testing.T) {
	m := surfacescope{}.Manifest()
	trovato := false
	for _, p := range m.Inputs {
		if p.Name == portaRicerca {
			trovato = p.Type == plugincontract.TypeUnscoped
		}
		if p.Required {
			t.Errorf("ingresso %s obbligatorio: basta sources o search", p.Name)
		}
	}
	if !trovato {
		t.Fatal("ingresso search di tipo unscoped mancante")
	}
	cfg := map[string]any{"domains": []string{"example.com"}, "cidrs": []string{"203.0.113.0/24"}, "labels": map[string]any{"search": "shodan"}, "iterate": false, "cloud_labels": false}
	out, err := prova(cfg, map[string]any{"search": []any{"shop.example.com", "terzi.example.org", "203.0.113.9", "198.51.100.1"}})
	if err != nil {
		t.Fatal(err)
	}
	if h := stringhe(out.Data["hosts"]); strings.Join(h, ",") != "shop.example.com,203.0.113.9" {
		t.Fatalf("hosts %v", h)
	}
	if fuori := out.Data["out_of_scope"].([]any); len(fuori) != 2 {
		t.Fatalf("fuori scope %v", fuori)
	}
}

// Una ricerca fermata al budget arriva marcata parziale: gli host nello
// scope passano, gli shadow-asset no (li risolverebbe come spariti).
func TestIngressoSearchParziale(t *testing.T) {
	cfg := map[string]any{"domains": []string{"example.com"}, "iterate": false, "cloud_labels": false}
	dati := map[string]any{
		"search":    map[string]any{"values": []any{"shop.example.com", "nuovo.example.com"}, "partial": true},
		"inventory": []any{"shop.example.com"},
	}
	out, err := prova(cfg, dati)
	if err != nil {
		t.Fatal(err)
	}
	if h := stringhe(out.Data["hosts"]); strings.Join(h, ",") != "nuovo.example.com,shop.example.com" {
		t.Fatalf("hosts %v", h)
	}
	if _, ok := out.Data[plugincontract.FindingsPort]; ok {
		t.Fatal("findings emessi con una ricerca parziale")
	}
	if sm := out.Data["summary"].(map[string]any); sm["search_partial"] != true {
		t.Fatalf("sommario %+v", sm)
	}
	// La stessa ricerca completa emette lo shadow-asset.
	dati["search"] = []any{"shop.example.com", "nuovo.example.com"}
	out, err = prova(cfg, dati)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := out.Data[plugincontract.FindingsPort]; !ok {
		t.Fatal("findings assenti con la ricerca completa")
	}
}
