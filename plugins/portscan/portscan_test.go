package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"testing"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/manifestcheck"
)

func TestPortscanTrovaLaPortaAperta(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	_, porta, _ := net.SplitHostPort(ln.Addr().String())

	// Una porta aperta e una quasi certamente chiusa.
	cfg := fmt.Sprintf(`{"host":"127.0.0.1","ports":"%s,1","timeout_ms":500}`, porta)
	out, err := portscan{}.Execute(context.Background(), plugincontract.Input{Config: json.RawMessage(cfg)})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	res := out.Data["result"].(map[string]any)
	if res["host"] != "127.0.0.1" {
		t.Errorf("host = %v", res["host"])
	}
	aperte := res["open"].([]int)
	if len(aperte) != 1 || fmt.Sprint(aperte[0]) != porta {
		t.Fatalf("porte aperte = %v, attesa solo %s", aperte, porta)
	}
	// open_csv e' la forma confrontabile con una cella di CSV.
	if res["open_csv"] != porta {
		t.Errorf("open_csv = %v, atteso %s", res["open_csv"], porta)
	}
	if res["scanned"] != 2 {
		t.Errorf("scanned = %v, attese 2", res["scanned"])
	}
	if len(res["closed"].([]int)) != 1 {
		t.Errorf("closed = %v", res["closed"])
	}
}

// L'host puo' arrivare da un nodo a monte — tipicamente una riga di CSV.
func TestPortscanHostDalDato(t *testing.T) {
	out, err := portscan{}.Execute(context.Background(), plugincontract.Input{
		Config: json.RawMessage(`{"ports":"1","timeout_ms":200,"host_path":"indirizzo"}`),
		Data:   map[string]any{"host": map[string]any{"indirizzo": "127.0.0.1", "nome": "locale"}},
	})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if got := out.Data["result"].(map[string]any)["host"]; got != "127.0.0.1" {
		t.Fatalf("host = %v", got)
	}
}

func TestPortscanHostMancante(t *testing.T) {
	_, err := portscan{}.Execute(context.Background(), plugincontract.Input{Config: json.RawMessage(`{"ports":"22"}`)})
	if err == nil {
		t.Fatal("senza host il nodo deve fallire")
	}
}

func TestPortscanCampoInesistente(t *testing.T) {
	_, err := portscan{}.Execute(context.Background(), plugincontract.Input{
		Config: json.RawMessage(`{"ports":"22","host_path":"non_esiste"}`),
		Data:   map[string]any{"host": map[string]any{"indirizzo": "127.0.0.1"}},
	})
	if err == nil || !strings.Contains(err.Error(), "non_esiste") {
		t.Fatalf("atteso un errore che nomini il campo, ho %v", err)
	}
}

// I valori fuori scala si rifiutano con un errore che nomina il campo, prima di
// aprire anche una sola connessione.
func TestPortscanLimitiDiRisorse(t *testing.T) {
	casi := map[string]string{
		`{"host":"127.0.0.1","ports":"22","concurrency":100000}`: "concurrency",
		`{"host":"127.0.0.1","ports":"22","retries":6}`:          "retries",
		`{"host":"127.0.0.1","ports":"22","retries":-1}`:         "retries",
		`{"host":"127.0.0.1","ports":"22","timeout_ms":3600000}`: "timeout_ms",
	}
	for cfg, campo := range casi {
		_, err := portscan{}.Execute(context.Background(), plugincontract.Input{Config: json.RawMessage(cfg)})
		if err == nil || !strings.Contains(err.Error(), campo) {
			t.Errorf("%s: atteso errore su %s, ottenuto %v", cfg, campo, err)
		}
	}
	// I massimi stessi sono ammessi.
	if err := verificaLimiti(config{Parallelismo: maxParallelismo, Ritentativi: maxRitentativi, TimeoutMs: maxTimeoutMs}); err != nil {
		t.Fatalf("i valori massimi devono essere ammessi: %v", err)
	}
}

// Una scansione annullata non deve restituire un risultato parziale spacciato
// per completo: meglio un errore.
func TestPortscanAnnullata(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := portscan{}.Execute(ctx, plugincontract.Input{
		Config: json.RawMessage(`{"host":"127.0.0.1","ports":"1-100","timeout_ms":100}`),
	})
	if err == nil {
		t.Fatal("la scansione annullata doveva riportare un errore")
	}
}

// Il render alimenta la tabella della GUI: una riga per porta.
func TestPortscanRender(t *testing.T) {
	out, err := portscan{}.Execute(context.Background(), plugincontract.Input{
		Config: json.RawMessage(`{"host":"127.0.0.1","ports":"1,2,3","timeout_ms":150}`),
	})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	var r struct {
		Rows []map[string]any `json:"rows"`
	}
	if err := json.Unmarshal(out.Render, &r); err != nil {
		t.Fatalf("render non JSON: %v", err)
	}
	if len(r.Rows) != 3 {
		t.Fatalf("righe = %d, attese 3", len(r.Rows))
	}
	if _, c := r.Rows[0]["open"]; !c {
		t.Errorf("manca la colonna open: %v", r.Rows[0])
	}
}

// Gli esempi passano dagli stessi controlli di Execute: la specifica delle
// porte e i tetti alle risorse.
func TestEsempiManifest(t *testing.T) {
	manifestcheck.Esempi(t, portscan{}.Manifest(), func(c config) error {
		if _, err := ParsePorte(c.Porte); err != nil {
			return err
		}
		return verificaLimiti(c)
	})
}
