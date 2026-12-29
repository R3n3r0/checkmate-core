package main

import (
	"context"
	"encoding/json"
	"fmt"
	"go-va-continous-scanner/plugincontract"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// --- esecuzione ---

func esegui(t *testing.T, raw string, dati map[string]any, proxy string) (plugincontract.Output, error) {
	t.Helper()
	return zapbaseline{}.Execute(context.Background(), plugincontract.Input{Config: json.RawMessage(raw), Data: dati, Proxy: proxy})
}

// zapFinto prepara dirZAP con un zap.jar vuoto e limiti di processo larghi.
func zapFinto(t *testing.T) {
	t.Helper()
	vecchia := dirZAP
	dirZAP = t.TempDir()
	if err := os.WriteFile(filepath.Join(dirZAP, "zap.jar"), []byte("PK"), 0o644); err != nil {
		t.Fatal(err)
	}
	pl := limitiProcesso
	limitiProcesso = func() (uint64, uint64) { return 0, 0 }
	t.Cleanup(func() { dirZAP, limitiProcesso = vecchia, pl })
}

func TestExecuteSenzaProxy(t *testing.T) {
	zapFinto(t)
	_, err := esegui(t, `{"target":"https://www.example.com"}`, nil, "")
	if err == nil || !strings.Contains(err.Error(), "proxy netguard") {
		t.Fatalf("errore atteso sul proxy, avuto %v", err)
	}
}

func TestExecuteSenzaZAP(t *testing.T) {
	vecchia := dirZAP
	dirZAP = t.TempDir()
	defer func() { dirZAP = vecchia }()
	_, err := esegui(t, `{"target":"https://www.example.com"}`, nil, proxyProva)
	if err == nil || !strings.Contains(err.Error(), "ZAP=1") {
		t.Fatalf("errore atteso su ZAP assente, avuto %v", err)
	}
}

func TestExecuteIrraggiungibile(t *testing.T) {
	zapFinto(t)
	prima := eseguiZAP
	eseguiZAP = func(context.Context, esecuzione) ([]byte, []byte, error) {
		t.Fatal("ZAP lanciato contro un bersaglio che non risponde")
		return nil, nil, nil
	}
	defer func() { eseguiZAP = prima }()
	// Una porta chiusa su loopback.
	srv := httptest.NewServer(http.NotFoundHandler())
	u := srv.URL
	srv.Close()
	out, err := esegui(t, `{"target":"`+u+`"}`, nil, proxyProva)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := out.Data[plugincontract.FindingsPort]; ok {
		t.Fatal("findings emessi senza scansione")
	}
}

func TestExecuteBersaglioMetadata(t *testing.T) {
	zapFinto(t)
	_, err := esegui(t, `{"target":"http://169.254.169.254/latest"}`, nil, proxyProva)
	if err == nil || !strings.Contains(err.Error(), "netguard") {
		t.Fatalf("metadata cloud non bloccato: %v", err)
	}
}

// Con eseguiZAP sostituito: codici di uscita e finding.
func TestExecuteCodici(t *testing.T) {
	zapFinto(t)
	srv := httptest.NewServer(http.NotFoundHandler())
	defer srv.Close()
	prima := eseguiZAP
	defer func() { eseguiZAP = prima }()
	for _, c := range []struct {
		codice  int
		finding bool
	}{{0, true}, {2, true}, {1, false}} {
		c := c
		eseguiZAP = func(_ context.Context, r esecuzione) ([]byte, []byte, error) {
			scriviRapporto(t, filepath.Join(r.lavoro, "report"), srv.URL)
			if c.codice == 0 {
				return []byte("Automation plan succeeded!\n"), nil, nil
			}
			return []byte("Job spider error: qualcosa " + proxyProva + "\n"), nil, &exitFinto{c.codice}
		}
		out, err := esegui(t, `{"target":"`+srv.URL+`"}`, nil, proxyProva)
		if err != nil {
			t.Fatalf("codice %d: %v", c.codice, err)
		}
		_, ok := out.Data[plugincontract.FindingsPort]
		if ok != c.finding {
			t.Errorf("codice %d: findings %v, attesi %v (%v)", c.codice, ok, c.finding, out.Data["result"])
		}
		tutto, _ := json.Marshal(out)
		if strings.Contains(string(tutto), "0123456789abcdef0123456789abcdef") {
			t.Errorf("codice %d: credenziale del proxy nell'uscita", c.codice)
		}
	}
	// Nessun rapporto: errore.
	eseguiZAP = func(context.Context, esecuzione) ([]byte, []byte, error) {
		return nil, []byte("java.lang.OutOfMemoryError"), &exitFinto{1}
	}
	if _, err := esegui(t, `{"target":"`+srv.URL+`"}`, nil, proxyProva); err == nil || !strings.Contains(err.Error(), "OutOfMemoryError") {
		t.Errorf("errore atteso senza rapporto: %v", err)
	}
}

// exitFinto si comporta come un *exec.ExitError per codiceUscita.
type exitFinto struct{ codice int }

func (e *exitFinto) Error() string { return fmt.Sprintf("exit status %d", e.codice) }
func (e *exitFinto) ExitCode() int { return e.codice }
