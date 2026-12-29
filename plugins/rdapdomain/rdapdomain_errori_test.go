package main

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/netguard"
)

func TestNonTrovato(t *testing.T) {
	fissaOra(t)
	avvia(t, nil)
	out := esegui(t, map[string]any{"domain": "libero.com"}, nil)
	f := perChiave(t, out)["expiry"]
	if f == nil || f["severity"] != "high" || out.Data["result"].(map[string]any)["found"] != false {
		t.Fatalf("non trovato = %v", out.Data)
	}
}

// Errori del registro o del bootstrap: niente uscita findings.
func TestErroriNienteFindings(t *testing.T) {
	fissaOra(t)
	r := avvia(t, nil)
	r.status = http.StatusTooManyRequests
	out := esegui(t, map[string]any{"domain": "esempio.com"}, nil)
	if _, ok := out.Data[plugincontract.FindingsPort]; ok {
		t.Fatal("con un 429 l'uscita findings non deve esserci")
	}
	if e, _ := out.Data["result"].(map[string]any)["error"].(string); !strings.Contains(e, "429") {
		t.Errorf("errore = %q", e)
	}

	// TLD senza RDAP.
	out = esegui(t, map[string]any{"domain": "esempio.de"}, nil)
	if _, ok := out.Data[plugincontract.FindingsPort]; ok {
		t.Fatal("TLD senza RDAP: niente findings")
	}

	// Bootstrap irraggiungibile, nessuna cache.
	t.Setenv(EnvURLBootstrap, "http://127.0.0.1:1/dns.json?token=SEGRETO")
	out = esegui(t, map[string]any{"domain": "esempio.com", "timeout_ms": 3000}, nil)
	if _, ok := out.Data[plugincontract.FindingsPort]; ok {
		t.Fatal("bootstrap irraggiungibile: niente findings")
	}
	if e, _ := out.Data["result"].(map[string]any)["error"].(string); e == "" || strings.Contains(e, "SEGRETO") || strings.Contains(e, "dns.json") {
		t.Errorf("errore = %q", e)
	}
}

func TestCacheBootstrap(t *testing.T) {
	ora := fissaOra(t)
	r := avvia(t, map[string]string{"esempio.com": rdap("esempio.com", "2030-01-01T00:00:00Z", nil, &vero)})
	esegui(t, map[string]any{"domain": "esempio.com"}, nil)
	esegui(t, map[string]any{"domain": "esempio.com"}, nil)
	if n := r.bootstrap.Load(); n != 1 {
		t.Fatalf("bootstrap scaricato %d volte, atteso 1", n)
	}
	adesso = func() time.Time { return ora.Add(25 * time.Hour) }
	esegui(t, map[string]any{"domain": "esempio.com"}, nil)
	if n := r.bootstrap.Load(); n != 2 {
		t.Fatalf("dopo 25 ore il bootstrap va riscaricato (%d)", n)
	}
}

func TestSuffissiMultiEtichetta(t *testing.T) {
	fissaOra(t)
	avvia(t, map[string]string{"esempio.co.uk": rdap("esempio.co.uk", "2030-01-01T00:00:00Z", []string{"client transfer prohibited"}, &vero)})
	out := esegui(t, map[string]any{"domain": "shop.esempio.co.uk"}, nil)
	if f := perChiave(t, out)["expiry"]; f == nil || f["asset"] != "esempio.co.uk" {
		t.Fatalf("co.uk = %v", out.Data)
	}
}

func TestDominioDalDato(t *testing.T) {
	fissaOra(t)
	avvia(t, map[string]string{"esempio.com": rdap("esempio.com", "2030-01-01T00:00:00Z", nil, &vero)})
	fs := perChiave(t, esegui(t, map[string]any{"domain_path": "nome"}, map[string]any{"domain": map[string]any{"nome": "esempio.com"}}))
	if fs["expiry"] == nil {
		t.Fatal("manca expiry")
	}
}

func TestNetguard(t *testing.T) {
	avvia(t, nil)
	t.Setenv(netguard.EnvBloccaPrivati, "1")
	t.Setenv(EnvURLBootstrap, "http://127.0.0.1:9/nuovo.json")
	out := esegui(t, map[string]any{"domain": "esempio.com"}, nil)
	if _, ok := out.Data[plugincontract.FindingsPort]; ok {
		t.Fatal("bloccato da netguard: niente findings")
	}
}

func TestRispostaOltreIlLimite(t *testing.T) {
	fissaOra(t)
	avvia(t, map[string]string{"esempio.com": `{"objectClassName":"domain","x":"` + strings.Repeat("a", maxRisposta) + `"}`})
	out := esegui(t, map[string]any{"domain": "esempio.com"}, nil)
	if _, ok := out.Data[plugincontract.FindingsPort]; ok {
		t.Fatal("risposta oltre il limite: niente findings")
	}
}
