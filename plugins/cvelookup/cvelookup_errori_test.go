package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestCVELookupChiaveAssente(t *testing.T) {
	prepara(t, &nvdFinto{})
	t.Setenv("TEST_NVD_VUOTA", "")
	_, err := esegui(t, map[string]any{"host": "h", "cpes": []string{"cpe:/a:a:b:1"}, "api_key_env": "TEST_NVD_VUOTA"}, nil)
	if err == nil || !strings.Contains(err.Error(), "TEST_NVD_VUOTA") {
		t.Fatalf("atteso errore sulla variabile vuota: %v", err)
	}
	// Un valore al posto del nome viene rifiutato senza essere ripetuto.
	_, err = esegui(t, map[string]any{"host": "h", "cpes": []string{"cpe:/a:a:b:1"}, "api_key_env": "abc-123-segreto"}, nil)
	if err == nil || strings.Contains(err.Error(), "segreto") {
		t.Fatalf("api_key_env con un valore: %v", err)
	}
}

func TestCVELookupLimiteNVD(t *testing.T) {
	n := &nvdFinto{status: http.StatusForbidden}
	prepara(t, n)
	t.Setenv("TEST_NVD_KEY", "chiave-segreta")
	_, err := esegui(t, map[string]any{"host": "h", "api_key_env": "TEST_NVD_KEY", "cpes": []string{"cpe:/a:a:b:1", "cpe:/a:a:c:1", "cpe:/a:a:d:1"}}, nil)
	if err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("atteso errore 403: %v", err)
	}
	if strings.Contains(err.Error(), "chiave-segreta") {
		t.Fatal("la chiave non deve comparire nell'errore")
	}
	if len(n.richieste) != 1 {
		t.Fatalf("dopo un rifiuto per limite non si insiste: %d richieste", len(n.richieste))
	}
}

func TestCVELookupMassimoCPE(t *testing.T) {
	n := &nvdFinto{}
	prepara(t, n)
	var cpes []string
	for _, p := range []string{"a", "b", "c", "d"} {
		cpes = append(cpes, "cpe:/a:v:"+p+":1")
	}
	out, err := esegui(t, map[string]any{"host": "h", "cpes": cpes, "max_cpes": 2}, nil)
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if len(n.richieste) != 2 {
		t.Fatalf("attese 2 richieste, fatte %d", len(n.richieste))
	}
	avvisi := out.Data["summary"].(map[string]any)["warnings"].([]string)
	if len(avvisi) != 1 || !strings.Contains(avvisi[0], "2 CPE oltre") {
		t.Fatalf("avvisi: %v", avvisi)
	}
}

// Il limitatore non deve superare il numero di richieste per finestra.
func TestLimitatore(t *testing.T) {
	vecchia := finestraNVD
	finestraNVD = 200 * time.Millisecond
	defer func() { finestraNVD = vecchia }()
	l := &limitatore{}
	inizio := time.Now()
	for i := 0; i < 4; i++ {
		if err := l.attendi(context.Background(), 2); err != nil {
			t.Fatal(err)
		}
	}
	// 4 richieste a 2 per finestra: almeno una finestra di attesa.
	if d := time.Since(inizio); d < 190*time.Millisecond {
		t.Fatalf("limitatore troppo permissivo: %v", d)
	}
	// Se la prossima richiesta cadrebbe oltre la scadenza si rinuncia subito.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	l.attendi(context.Background(), 2)
	l.attendi(context.Background(), 2)
	if err := l.attendi(ctx, 2); err != errTempo {
		t.Fatalf("atteso errTempo, ottenuto %v", err)
	}
}

func TestCVELookupRispostaTroppoGrande(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"vulnerabilities":[`))
		blocco := []byte(strings.Repeat(" ", 1<<20))
		for i := 0; i < (maxRispostaNVD>>20)+2; i++ {
			w.Write(blocco)
		}
	}))
	defer srv.Close()
	prepara(t, &nvdFinto{})
	t.Setenv(EnvURLNVD, srv.URL)
	_, err := esegui(t, map[string]any{"host": "h", "cpes": []string{"cpe:/a:a:b:1"}}, nil)
	if err == nil || !strings.Contains(err.Error(), "MiB") {
		t.Fatalf("atteso errore di dimensione: %v", err)
	}
}

func TestCVELookupRedirectAltroHost(t *testing.T) {
	altro := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("la richiesta non doveva arrivare qui (apiKey=%q)", r.Header.Get("apiKey"))
	}))
	defer altro.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, strings.Replace(altro.URL, "127.0.0.1", "localhost", 1)+"/x", http.StatusFound)
	}))
	defer srv.Close()
	prepara(t, &nvdFinto{})
	t.Setenv(EnvURLNVD, srv.URL)
	t.Setenv("TEST_NVD_KEY", "k")
	if _, err := esegui(t, map[string]any{"host": "h", "cpes": []string{"cpe:/a:a:b:1"}, "api_key_env": "TEST_NVD_KEY"}, nil); err == nil {
		t.Fatal("il redirect verso un altro host doveva fallire")
	}
}

func TestCVELookupConfigNonValida(t *testing.T) {
	prepara(t, &nvdFinto{})
	for nome, cfg := range map[string]map[string]any{
		"match":   {"match": "fuzzy"},
		"max":     {"max_cpes": 1000},
		"per":     {"results_per_cpe": 5000},
		"timeout": {"timeout_ms": 500000},
	} {
		if _, err := esegui(t, cfg, nil); err == nil {
			t.Errorf("%s: atteso errore", nome)
		}
	}
	t.Setenv(EnvURLNVD, "file:///etc/passwd")
	if _, err := esegui(t, map[string]any{"host": "h", "cpes": []string{"cpe:/a:a:b:1"}}, nil); err == nil {
		t.Error("URL di NVD non http accettata")
	}
}
