package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"strings"
	"testing"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/manifestcheck"
)

func TestConfigNonValide(t *testing.T) {
	casi := []map[string]any{
		{"host": "127.0.0.1", "services": []string{"mysql"}},
		{"host": "127.0.0.1", "ports": map[string]any{"redis": 0}},
		{"host": "127.0.0.1", "ports": map[string]any{"redis": 70000}},
		{"host": "127.0.0.1", "ports": map[string]any{"mysql": 3306}},
		{"host": "127.0.0.1", "timeout_ms": 60001},
		{"host": "127.0.0.1", "timeout_ms": -1},
		{"host": "127.0.0.1", "sconosciuto": true},
		{"host": "-oN /etc/passwd"},
		{"host": "a b"},
		{},
	}
	for _, c := range casi {
		if _, err := prova(c, nil); err == nil {
			t.Errorf("%v: atteso errore", c)
		}
	}
	if _, err := prova(map[string]any{}, map[string]any{"host": 12}); err == nil {
		t.Error("host non stringa: atteso errore")
	}
}

func TestBSON(t *testing.T) {
	d := bsonT(docT{"a", "x", "n", int32(3), "f", 1.5, "b", true, "sub", docT{"k", "v"}, "arr", arrT{"p", "q"}})
	m, n, err := decodificaBSON(d, 0)
	if err != nil || n != len(d) {
		t.Fatalf("decodifica: %v (%d/%d)", err, n, len(d))
	}
	if m["a"] != "x" || m["n"] != int32(3) || m["f"] != 1.5 || m["b"] != true {
		t.Errorf("valori = %v", m)
	}
	if m["sub"].(map[string]any)["k"] != "v" || len(m["arr"].([]any)) != 2 {
		t.Errorf("annidati = %v", m)
	}
	// Documenti rotti: errore, mai panic.
	for _, rotto := range [][]byte{
		nil, {1, 2}, {5, 0, 0, 0, 1}, {255, 255, 255, 127, 0},
		d[:len(d)-3],
		{12, 0, 0, 0, 0x02, 'k', 0, 200, 0, 0, 0, 0},
		{8, 0, 0, 0, 0x10, 'k', 0, 0},
	} {
		if _, _, err := decodificaBSON(rotto, 0); err == nil {
			t.Errorf("%v: atteso errore", rotto)
		}
	}
	// Annidamento eccessivo.
	prof := docT{"x", int32(1)}
	for i := 0; i < 30; i++ {
		prof = docT{"d", prof}
	}
	if _, _, err := decodificaBSON(bsonT(prof), 0); err == nil {
		t.Error("annidamento eccessivo accettato")
	}
}

func TestLeggiOpMsgRifiutaLunghezze(t *testing.T) {
	var b []byte
	b = binary.LittleEndian.AppendUint32(b, maxMongo+1)
	b = binary.LittleEndian.AppendUint32(b, 1)
	b = binary.LittleEndian.AppendUint32(b, 1)
	b = binary.LittleEndian.AppendUint32(b, opMsg)
	if _, err := LeggiOpMsg(strings.NewReader(string(b)), 1); err == nil {
		t.Fatal("messaggio oltre il limite accettato")
	}
}

func TestCtxAnnullato(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	raw, _ := json.Marshal(map[string]any{"host": "127.0.0.1"})
	out, err := dbexposure{}.Execute(ctx, plugincontract.Input{Config: raw})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := out.Data[plugincontract.FindingsPort]; ok {
		t.Fatal("con il contesto annullato niente findings")
	}
}

// TestEsempiManifest fa passare la config di ogni esempio dalla stessa
// validazione di Execute: leggiConfig e poi la scelta dei servizi.
func TestEsempiManifest(t *testing.T) {
	manifestcheck.Esempi(t, dbexposure{}.Manifest(), func(c config) error {
		raw, err := json.Marshal(c)
		if err != nil {
			return err
		}
		cfg, err := leggiConfig(raw)
		if err != nil {
			return err
		}
		_, err = scegliServizi(cfg)
		return err
	})
}
