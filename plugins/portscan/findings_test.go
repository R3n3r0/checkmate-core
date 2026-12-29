package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"testing"

	"go-va-continous-scanner/plugincontract"
)

func TestPortscanFindings(t *testing.T) {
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

	cfg := fmt.Sprintf(`{"host":"127.0.0.1","ports":"%s,1","timeout_ms":500}`, porta)
	out, err := portscan{}.Execute(context.Background(), plugincontract.Input{Config: json.RawMessage(cfg)})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	lista, ok := out.Data[plugincontract.FindingsPort].([]any)
	if !ok || len(lista) != 1 {
		t.Fatalf("findings = %v, atteso uno solo", out.Data[plugincontract.FindingsPort])
	}
	f := lista[0].(map[string]any)
	if f["asset"] != "127.0.0.1" || f["kind"] != "open-port" || f["key"] != "tcp/"+porta || f["severity"] != "info" {
		t.Errorf("finding = %v", f)
	}
	if fmt.Sprint(f["port"]) != porta || f["protocol"] != "tcp" {
		t.Errorf("porta/protocollo = %v/%v", f["port"], f["protocol"])
	}
	// Le uscite di prima non cambiano.
	if _, c := out.Data["result"]; !c {
		t.Error("manca result")
	}
	if fmt.Sprint(out.Data["open_ports"]) != "["+porta+"]" {
		t.Errorf("open_ports = %v", out.Data["open_ports"])
	}
}

// Una scansione completa senza porte aperte emette una lista vuota: e' cio' che
// dice all'host che i finding del run precedente si sono chiusi.
func TestPortscanFindingsVuoti(t *testing.T) {
	out, err := portscan{}.Execute(context.Background(), plugincontract.Input{
		Config: json.RawMessage(`{"host":"127.0.0.1","ports":"1","timeout_ms":200}`),
	})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	lista, ok := out.Data[plugincontract.FindingsPort].([]any)
	if !ok || len(lista) != 0 {
		t.Fatalf("findings = %#v, attesa lista vuota", out.Data[plugincontract.FindingsPort])
	}
}

func TestFindingPorteNormalizzabili(t *testing.T) {
	for _, f := range FindingPorte("esempio.it", []int{22, 443}) {
		if !f.Normalize() {
			t.Errorf("finding non valido: %+v", f)
		}
	}
}

// TestHostIrraggiungibileSenzaFinding: se nessuna porta risponde, nemmeno con
// un rifiuto, il controllo non è avvenuto e l'uscita findings manca, così
// l'host non chiude le porte trovate aperte nel run precedente. Una porta
// chiusa su un host che risponde (rifiuto) emette invece la lista vuota.
func TestHostIrraggiungibileSenzaFinding(t *testing.T) {
	// 192.0.2.1 (TEST-NET-1) non risponde: le connessioni vanno in timeout.
	cfg := `{"host":"192.0.2.1","ports":"81","timeout_ms":200}`
	out, err := Plugin.Execute(context.Background(), plugincontract.Input{Config: json.RawMessage(cfg)})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := out.Data[plugincontract.FindingsPort]; ok {
		t.Error("host irraggiungibile: findings non deve essere emessa")
	}
	if r := out.Data["result"].(map[string]any)["reachable"]; r != false {
		t.Errorf("reachable=%v, atteso false", r)
	}

	// Porta chiusa su loopback: rifiuto = l'host risponde.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	porta := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	cfg = fmt.Sprintf(`{"host":"127.0.0.1","ports":"%d","timeout_ms":500}`, porta)
	out, err = Plugin.Execute(context.Background(), plugincontract.Input{Config: json.RawMessage(cfg)})
	if err != nil {
		t.Fatal(err)
	}
	if f, ok := out.Data[plugincontract.FindingsPort]; !ok || len(f.([]any)) != 0 {
		t.Errorf("porta chiusa su host raggiungibile: findings=%v, attesa lista vuota", f)
	}
}
