package main

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/manifestcheck"
)

func TestConfigNonValide(t *testing.T) {
	t.Setenv("SHODAN_TEST_KEY", chiave)
	t.Setenv("ORG_TEST", "org-1")
	troppe := make([]string, maxQuery+1)
	for i := range troppe {
		troppe[i] = fmt.Sprint("q", i)
	}
	casi := []map[string]any{
		{},
		{"provider": "fofa", "queries": []string{"x"}, "api_key_env": "SHODAN_TEST_KEY"},
		{"provider": "shodan", "api_key_env": "SHODAN_TEST_KEY"},
		{"provider": "shodan", "queries": troppe, "api_key_env": "SHODAN_TEST_KEY"},
		{"provider": "shodan", "queries": []string{"riga\nnuova"}, "api_key_env": "SHODAN_TEST_KEY"},
		{"provider": "shodan", "queries": []string{strings.Repeat("x", maxLungQuery+1)}, "api_key_env": "SHODAN_TEST_KEY"},
		{"provider": "shodan", "queries": []string{"x"}},
		{"provider": "shodan", "queries": []string{"x"}, "api_key_env": "VARIABILE_ASSENTE_XYZ"},
		{"provider": "shodan", "queries": []string{"x"}, "api_key_env": "SHODAN_TEST_KEY", "org_id_env": "ORG_TEST"},
		{"provider": "censys", "queries": []string{"x"}, "api_key_env": "SHODAN_TEST_KEY", "estimate_only": true},
		{"provider": "shodan", "queries": []string{"x"}, "api_key_env": "SHODAN_TEST_KEY", "max_credits": 101},
		{"provider": "shodan", "queries": []string{"x"}, "api_key_env": "SHODAN_TEST_KEY", "max_results": 10001},
		{"provider": "shodan", "queries": []string{"x"}, "api_key_env": "SHODAN_TEST_KEY", "timeout_ms": 120001},
		{"provider": "shodan", "queries": []string{"x"}, "api_key_env": "SHODAN_TEST_KEY", "sconosciuto": 1},
	}
	for _, c := range casi {
		b, _ := json.Marshal(c)
		if _, err := leggiConfig(b); err == nil {
			t.Errorf("%v: atteso errore", c)
		} else if strings.Contains(err.Error(), chiave) {
			t.Errorf("%v: la chiave nell'errore", c)
		}
	}
}

func TestCtxAnnullato(t *testing.T) {
	s := &shodanFinto{totale: 10, crediti: 10}
	prepara(t, s, EnvURLShodan)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	raw, _ := json.Marshal(map[string]any{"provider": "shodan", "queries": []string{"org:x"}, "api_key_env": "SHODAN_TEST_KEY"})
	out, err := ricerca{}.Execute(ctx, plugincontract.Input{Config: raw})
	if err == nil {
		if _, ok := out.Data[portaCandidati]; ok {
			t.Fatal("candidates con il contesto annullato")
		}
	}
}

// L'unica uscita con i bersagli e' unscoped: l'host la collega solo allo
// scope.
func TestPortaUnscoped(t *testing.T) {
	m := ricerca{}.Manifest()
	for _, p := range m.Outputs {
		if p.Name == portaCandidati && p.Type != plugincontract.TypeUnscoped {
			t.Fatalf("candidates di tipo %q", p.Type)
		}
		if p.Name == plugincontract.FindingsPort {
			t.Fatal("il plugin non deve emettere finding")
		}
	}
	if plugincontract.PortTypesCompatible(plugincontract.TypeUnscoped, plugincontract.TypeAny) {
		t.Fatal("unscoped compatibile con any")
	}
}

func TestEsempiManifest(t *testing.T) {
	t.Setenv("SHODAN_API_KEY", chiave)
	t.Setenv("CENSYS_TOKEN", "token")
	t.Setenv("CENSYS_ORG_ID", "org-1234")
	manifestcheck.Esempi(t, ricerca{}.Manifest(), func(c config) error {
		b, err := json.Marshal(c)
		if err != nil {
			return err
		}
		_, err = leggiConfig(b)
		return err
	})
}
