package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestShodanBudget(t *testing.T) {
	s := &shodanFinto{totale: 250, crediti: 40}
	prepara(t, s, EnvURLShodan)
	out, err := esegui(t, map[string]any{"provider": "shodan", "queries": []string{`org:"Example"`}, "api_key_env": "SHODAN_TEST_KEY", "max_credits": 2})
	if err != nil {
		t.Fatal(err)
	}
	// Con un filtro ogni pagina costa: 3 pagine servirebbero, il budget ne paga 2.
	if n := s.ricerche(); n != 2 {
		t.Fatalf("pagine chieste %d, attese 2", n)
	}
	sm := out.Data["summary"].(map[string]any)
	if sm["credits_spent"] != 2 || sm["truncated"] != true || sm["credits_needed"] != 3 || sm["credits_left"] != 38 {
		t.Fatalf("sommario: %+v", sm)
	}
	parz, ok := out.Data[portaCandidati].(map[string]any)
	if !ok || parz["partial"] != true {
		t.Fatalf("candidates assente o non marcato parziale con il budget raggiunto: %T", out.Data[portaCandidati])
	}
	cand, ok := parz["values"].([]any)
	if !ok {
		t.Fatal("candidates senza values")
	}
	// 200 nomi h*.example.com, wild.example.com, 200 IP (203.0.113.0-199); mai l'IP privato.
	if len(cand) != 401 {
		t.Fatalf("candidati %d, attesi 401", len(cand))
	}
	b, _ := json.Marshal(out)
	if strings.Contains(string(b), chiave) || strings.Contains(string(b), "10.0.0.5") {
		t.Fatal("chiave o IP privato nell'uscita")
	}
	if cand[0] != "h0.example.com" || cand[len(cand)-1] != "203.0.113.199" {
		t.Fatalf("ordine: %v ... %v", cand[0], cand[len(cand)-1])
	}
}

func TestShodanSoloNomiSpenti(t *testing.T) {
	s := &shodanFinto{totale: 5, crediti: 10}
	prepara(t, s, EnvURLShodan)
	// Senza filtro la prima pagina e' gratuita.
	out, err := esegui(t, map[string]any{"provider": "shodan", "queries": []string{"nginx"}, "api_key_env": "SHODAN_TEST_KEY", "include_hostnames": false})
	if err != nil {
		t.Fatal(err)
	}
	cand := out.Data[portaCandidati].([]any)
	if len(cand) != 5 || out.Data["summary"].(map[string]any)["credits_spent"] != 0 {
		t.Fatalf("candidati %v, sommario %+v", cand, out.Data["summary"])
	}
	for _, c := range cand {
		if strings.Contains(c.(string), "example.com") {
			t.Fatal("nomi presenti con include_hostnames spento")
		}
	}
}

func TestShodanMaxResults(t *testing.T) {
	s := &shodanFinto{totale: 300, crediti: 10}
	prepara(t, s, EnvURLShodan)
	out, err := esegui(t, map[string]any{"provider": "shodan", "queries": []string{"port:443"}, "api_key_env": "SHODAN_TEST_KEY", "max_credits": 10, "max_results": 50})
	if err != nil {
		t.Fatal(err)
	}
	parz := out.Data[portaCandidati].(map[string]any)
	if parz["partial"] != true {
		t.Fatal("max_results raggiunto: candidates non marcato parziale")
	}
	if cand := parz["values"].([]any); len(cand) != 50 {
		t.Fatalf("candidati %d, attesi 50", len(cand))
	}
	if s.ricerche() != 1 {
		t.Fatalf("pagine chieste %d", s.ricerche())
	}
}

func TestShodanStima(t *testing.T) {
	s := &shodanFinto{totale: 1234, crediti: 10}
	prepara(t, s, EnvURLShodan)
	out, err := esegui(t, map[string]any{"provider": "shodan", "queries": []string{"org:x", "nginx"}, "api_key_env": "SHODAN_TEST_KEY", "estimate_only": true})
	if err != nil {
		t.Fatal(err)
	}
	if s.ricerche() != 0 {
		t.Fatal("estimate_only ha speso crediti")
	}
	if _, ok := out.Data[portaCandidati]; ok {
		t.Fatal("candidates con estimate_only")
	}
	// 10 pagine per query; senza filtro la prima e' gratuita: 10 + 9.
	if n := out.Data["summary"].(map[string]any)["credits_needed"]; n != 19 {
		t.Fatalf("credits_needed %v", n)
	}
}

func TestShodanErrori(t *testing.T) {
	s := &shodanFinto{totale: 10, crediti: 10, errore: 500}
	prepara(t, s, EnvURLShodan)
	out, err := esegui(t, map[string]any{"provider": "shodan", "queries": []string{"org:x"}, "api_key_env": "SHODAN_TEST_KEY"})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := out.Data[portaCandidati]; ok {
		t.Fatal("candidates con una ricerca fallita")
	}
	if out.Data["summary"].(map[string]any)["complete"] != false {
		t.Fatal("complete atteso falso")
	}

	t.Setenv("SHODAN_TEST_KEY", "sbagliata")
	_, err = esegui(t, map[string]any{"provider": "shodan", "queries": []string{"org:x"}, "api_key_env": "SHODAN_TEST_KEY"})
	if err == nil || !strings.Contains(err.Error(), "rifiutato la chiave") || strings.Contains(err.Error(), "sbagliata") {
		t.Fatalf("chiave rifiutata: %v", err)
	}
}
