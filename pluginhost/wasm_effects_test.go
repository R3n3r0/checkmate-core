package pluginhost

import (
	"strings"
	"testing"

	"go-va-continous-scanner/plugincontract"
)

// TestVerificaSenzaEffetti copre l'invariante del runtime wasm: solo
// effects:["none"], e un manifest che non dichiara effetti è rifiutato (il
// default prudente vale net:*, che la sandbox senza WASI non può onorare).
func TestVerificaSenzaEffetti(t *testing.T) {
	casi := []struct {
		nome    string
		effetti []plugincontract.Effect
		ok      bool
	}{
		{"none", []plugincontract.Effect{plugincontract.EffectNone}, true},
		{"non dichiarati", nil, false},
		{"vuoti", []plugincontract.Effect{}, false},
		{"net pubblico", []plugincontract.Effect{plugincontract.EffectNetPublic}, false},
		{"none piu altro", []plugincontract.Effect{plugincontract.EffectNone, plugincontract.EffectSecrets}, false},
		{"intrusive", []plugincontract.Effect{plugincontract.EffectIntrusive}, false},
	}
	for _, c := range casi {
		t.Run(c.nome, func(t *testing.T) {
			err := verificaSenzaEffetti(plugincontract.Manifest{Name: "x", Effects: c.effetti})
			if c.ok && err != nil {
				t.Fatalf("atteso ammesso, errore: %v", err)
			}
			if !c.ok && err == nil {
				t.Fatal("atteso rifiuto, nessun errore")
			}
		})
	}
}

// TestLoadRunnerWasmGuardie: il dispatch esplicito conosce RuntimeWasm e ne
// rifiuta rootfs e capability (la sandbox wasm non li usa).
func TestLoadRunnerWasmGuardie(t *testing.T) {
	if _, err := LoadRunnerConCapabilities("x.wasm", RuntimeWasm, "/rootfs", nil); err == nil {
		t.Fatal("atteso rifiuto di un rootfs per il runtime wasm")
	}
	_, err := LoadRunnerConCapabilities("x.wasm", RuntimeWasm, "", []string{"CAP_NET_RAW"})
	if err == nil {
		t.Fatal("attesa capability rifiutata per il runtime wasm")
	}
	if _, ok := err.(*CapabilityError); !ok {
		t.Fatalf("atteso CapabilityError, ottenuto %T", err)
	}
	// Con un percorso inesistente il dispatch raggiunge comunque LoadWasm
	// (il case esiste): l'errore è di lettura file, non "runtime sconosciuto".
	_, err = LoadRunnerConCapabilities("inesistente.wasm", RuntimeWasm, "", nil)
	if err == nil || strings.Contains(err.Error(), "sconosciuto") {
		t.Fatalf("atteso errore di load del .wasm, ottenuto: %v", err)
	}
}
