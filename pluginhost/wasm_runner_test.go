package pluginhost

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"go-va-continous-scanner/plugincontract"
)

// fixtureWasm e' il modulo .wasm di riferimento (crate plugins/wasm-template,
// compilato per wasm32-unknown-unknown). Non e' versionato: il test si salta
// finche' non lo si mette qui, cosi' il build non dipende da una toolchain
// Rust. Per accenderlo:
//
//	cd plugins/wasm-template
//	cargo build --release --target wasm32-unknown-unknown
//	cp target/wasm32-unknown-unknown/release/wasm_esempio.wasm \
//	   ../../pluginhost/testdata/esempio.wasm
const fixtureWasm = "testdata/esempio.wasm"

func caricaFixture(t *testing.T) *WasmRunner {
	t.Helper()
	if _, err := os.Stat(fixtureWasm); err != nil {
		t.Skipf("fixture %s assente: compila plugins/wasm-template per abilitare il test", filepath.Clean(fixtureWasm))
	}
	r, err := LoadWasm(context.Background(), fixtureWasm)
	if err != nil {
		t.Fatalf("LoadWasm: %v", err)
	}
	t.Cleanup(func() { _ = r.Close() })
	return r
}

func TestWasmManifest(t *testing.T) {
	r := caricaFixture(t)
	m := r.Manifest()
	if m.Name == "" {
		t.Fatal("manifest senza nome")
	}
	if m.APIVersion != plugincontract.APIVersion {
		t.Fatalf("api_version %d, atteso %d", m.APIVersion, plugincontract.APIVersion)
	}
	if r.Runtime() != RuntimeWasm {
		t.Fatalf("runtime %q, atteso %q", r.Runtime(), RuntimeWasm)
	}
}

func TestWasmExecute(t *testing.T) {
	r := caricaFixture(t)
	in := plugincontract.Input{
		Data: map[string]any{
			"responses": []any{
				map[string]any{"url": "https://ex.test/a", "status": 200, "body": "contiene secret-marker qui"},
				map[string]any{"url": "https://ex.test/b", "status": 200, "body": "pagina pulita"},
			},
		},
	}
	out, err := r.Execute(context.Background(), in)
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	lista, ok := out.Data[plugincontract.FindingsPort].([]any)
	if !ok || len(lista) != 1 {
		t.Fatalf("atteso 1 finding sulla pagina col marker, Data=%#v", out.Data)
	}
	f, _ := lista[0].(map[string]any)
	if f["asset"] != "https://ex.test/a" {
		t.Fatalf("asset del finding = %v", f["asset"])
	}
}
