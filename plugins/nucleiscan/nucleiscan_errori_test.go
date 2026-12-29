package main

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/netguard"
)

func TestExecuteErroriDiNuclei(t *testing.T) {
	errUscita := errors.New("exit status 1")
	t.Run("errore senza output", func(t *testing.T) {
		srv := ambienteTest(t, func(_ context.Context, args []string) ([]byte, []byte, error) {
			return nil, []byte("\n[FTL] Could not run nuclei on " + strings.TrimPrefix(args[0], "-target=") + "\n"), errUscita
		})
		_, err := esegui(t, `{"target":"`+srv.URL+`/?token=SEGRETO"}`)
		if err == nil || !strings.Contains(err.Error(), "Could not run nuclei") || strings.Contains(err.Error(), "SEGRETO") {
			t.Fatalf("errore = %v", err)
		}
	})
	t.Run("errore con output parziale", func(t *testing.T) {
		srv := ambienteTest(t, func(context.Context, []string) ([]byte, []byte, error) {
			return fixture(t), []byte("[ERR] qualcosa"), errUscita
		})
		out, err := esegui(t, `{"target":"`+srv.URL+`"}`)
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := out.Data[plugincontract.FindingsPort]; ok {
			t.Error("finding emessi da un'esecuzione fallita")
		}
		if len(out.Data["matches"].([]map[string]any)) != 4 {
			t.Error("i riscontri vanno comunque mostrati")
		}
	})
	t.Run("output troppo grande", func(t *testing.T) {
		srv := ambienteTest(t, func(context.Context, []string) ([]byte, []byte, error) {
			return nil, nil, errOutputTroppoGrande
		})
		if _, err := esegui(t, `{"target":"`+srv.URL+`"}`); !errors.Is(err, errOutputTroppoGrande) {
			t.Fatalf("errore = %v", err)
		}
	})
	t.Run("timeout", func(t *testing.T) {
		srv := ambienteTest(t, func(ctx context.Context, _ []string) ([]byte, []byte, error) {
			<-ctx.Done()
			return fixture(t), nil, ctx.Err()
		})
		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		defer cancel()
		_, err := nucleiscan{}.Execute(ctx, plugincontract.Input{Config: json.RawMessage(`{"target":"` + srv.URL + `"}`)})
		if err == nil || !strings.Contains(err.Error(), "interrotto") {
			t.Fatalf("errore = %v", err)
		}
	})
	t.Run("troppi risultati", func(t *testing.T) {
		var b strings.Builder
		for i := 0; i <= maxRisultati; i++ {
			b.WriteString(`{"template-id":"t` + string(rune('a'+i%26)) + `","info":{"severity":"low"}}` + "\n")
		}
		srv := ambienteTest(t, func(context.Context, []string) ([]byte, []byte, error) { return []byte(b.String()), nil, nil })
		out, err := esegui(t, `{"target":"`+srv.URL+`"}`)
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := out.Data[plugincontract.FindingsPort]; ok {
			t.Error("finding emessi da un elenco troncato")
		}
	})
}

func TestExecuteNetguardEDipendenze(t *testing.T) {
	chiamato := false
	ambienteTest(t, func(context.Context, []string) ([]byte, []byte, error) {
		chiamato = true
		return nil, nil, nil
	})
	_, err := esegui(t, `{"target":"http://169.254.169.254/latest/meta-data/"}`)
	if !errors.Is(err, netguard.ErrBloccato) || chiamato {
		t.Fatalf("metadata cloud: err=%v chiamato=%v", err, chiamato)
	}

	t.Setenv(netguard.EnvBloccaPrivati, "1")
	if _, err := esegui(t, `{"target":"http://127.0.0.1:8080"}`); !errors.Is(err, netguard.ErrBloccato) {
		t.Fatalf("loopback con blocco stretto: %v", err)
	}
	t.Setenv(netguard.EnvBloccaPrivati, "")

	dirTemplate = filepath.Join(t.TempDir(), "assente")
	if _, err := esegui(t, `{"target":"http://192.0.2.1"}`); err == nil || !strings.Contains(err.Error(), "template di nuclei assenti") {
		t.Fatalf("template assenti: %v", err)
	}

	for _, cfg := range []string{`{}`, `{"target":"-x"}`, `{"rate_limit":1000,"target":"http://192.0.2.1"}`, `{"argomenti":"-o /tmp/x"}`} {
		if _, err := esegui(t, cfg); err == nil {
			t.Errorf("config %s accettata", cfg)
		}
	}
}
