package agent

import (
	"encoding/json"
	"strings"
	"testing"

	"go-va-continous-scanner/logger"
	"go-va-continous-scanner/plugincontract"

	"github.com/cloudwego/eino/schema"
)

// nuovoAgente prepara un Executor con registry e modello finti.
func nuovoAgente(t *testing.T, reg *registroFinto, c *copione) *Executor {
	t.Helper()
	logger.InitLogger()
	e := New(reg)
	e.NuovoModello = fabbrica(c)
	return e
}

// cfgJSON serializza una config del nodo.
func cfgJSON(t *testing.T, cfg map[string]any) json.RawMessage {
	t.Helper()
	b, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// traccia legge l'uscita result.
func traccia(t *testing.T, out plugincontract.Output) Traccia {
	t.Helper()
	b, _ := json.Marshal(out.Data[PortResult])
	var tr Traccia
	if err := json.Unmarshal(b, &tr); err != nil {
		t.Fatalf("result non decodificabile: %v", err)
	}
	return tr
}

// findingOut costruisce un'uscita di plugin con i finding indicati.
func findingOut(fs ...plugincontract.Finding) plugincontract.Output {
	return plugincontract.Output{Data: map[string]any{
		"result":   map[string]any{"ok": true},
		"findings": plugincontract.FindingsData(fs),
	}}
}

// ultimoMessaggioTool ritorna il contenuto dell'ultimo messaggio di uno
// strumento visto dal modello.
func ultimoMessaggioTool(in []*schema.Message) string {
	for i := len(in) - 1; i >= 0; i-- {
		if in[i].Role == schema.Tool {
			return in[i].Content
		}
	}
	return ""
}

func contiene(s string, parti ...string) bool {
	for _, p := range parti {
		if !strings.Contains(s, p) {
			return false
		}
	}
	return true
}
