package pluginhost

import (
	"context"
	"encoding/json"
	"fmt"
	"os"

	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/api"

	"go-va-continous-scanner/plugincontract"
)

// WasmRunner esegue un plugin come modulo WebAssembly tramite wazero (host
// puro-Go, nessun cgo). Il modulo gira SENZA WASI: niente rete, niente disco,
// niente orologio: la sandbox e' la memoria lineare e basta. Per questo e'
// ammesso solo a plugin SENZA effetti (puro calcolo).
//
// Il modulo compilato e' conservato una volta; ogni Execute istanzia un modulo
// FRESCO e lo chiude a fine chiamata: memoria pulita a ogni run (determinismo,
// nessuno stato che trapela fra esecuzioni) e sicurezza nelle chiamate
// concorrenti senza lock condivisi.
type WasmRunner struct {
	manifest plugincontract.Manifest
	runtime  wazero.Runtime
	compiled wazero.CompiledModule
}

// LoadWasm compila il modulo .wasm, ne legge il manifest e verifica la
// compatibilita' di contratto. Il ctx vale per la compilazione e la lettura
// del manifest; l'esecuzione usa il ctx passato a Execute.
func LoadWasm(ctx context.Context, path string) (*WasmRunner, error) {
	wasm, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("lettura .wasm %q: %w", path, err)
	}
	rt := wazero.NewRuntimeWithConfig(ctx, wazero.NewRuntimeConfig().WithCloseOnContextDone(true))
	compiled, err := rt.CompileModule(ctx, wasm)
	if err != nil {
		_ = rt.Close(ctx)
		return nil, fmt.Errorf("compilazione .wasm %q: %w", path, err)
	}
	r := &WasmRunner{runtime: rt, compiled: compiled}

	mod, err := r.istanzia(ctx)
	if err != nil {
		_ = rt.Close(ctx)
		return nil, err
	}
	defer mod.Close(ctx)

	man := mod.ExportedFunction(wasmManifest)
	if man == nil {
		_ = rt.Close(ctx)
		return nil, fmt.Errorf("il modulo %q non esporta %q", path, wasmManifest)
	}
	ris, err := man.Call(ctx)
	if err != nil {
		_ = rt.Close(ctx)
		return nil, fmt.Errorf("manifest() in %q: %w", path, err)
	}
	dati, err := leggiGuest(ctx, mod, ris[0])
	if err != nil {
		_ = rt.Close(ctx)
		return nil, err
	}
	if err := json.Unmarshal(dati, &r.manifest); err != nil {
		_ = rt.Close(ctx)
		return nil, fmt.Errorf("manifest non valido in %q: %w", path, err)
	}
	if err := checkAPIVersion(r.manifest); err != nil {
		_ = rt.Close(ctx)
		return nil, err
	}
	if err := verificaSenzaEffetti(r.manifest); err != nil {
		_ = rt.Close(ctx)
		return nil, err
	}
	return r, nil
}

// verificaSenzaEffetti impone l'invariante del runtime wasm: il modulo gira
// senza WASI e non può toccare rete o disco, quindi NON può avere effetti
// esterni. Il manifest deve dichiararlo in modo esplicito: un manifest senza
// Effects vale il default prudente (net:public, net:private, intrusive), che
// contraddice la sandbox; l'unico effetto ammesso è "none".
func verificaSenzaEffetti(m plugincontract.Manifest) error {
	if !m.EffectsDeclared() {
		return fmt.Errorf("plugin wasm %q: deve dichiarare effects:[\"none\"] (senza WASI non accede a rete o disco)", m.Name)
	}
	for _, e := range m.Effects {
		if e != plugincontract.EffectNone {
			return fmt.Errorf("plugin wasm %q: il runtime wasm ammette solo plugin senza effetti, trovato %q", m.Name, e)
		}
	}
	return nil
}

func (r *WasmRunner) istanzia(ctx context.Context) (api.Module, error) {
	// Nome vuoto = istanza anonima: se ne possono creare piu' d'una dallo stesso
	// modulo compilato. Niente stdout/stderr/args/env: sandbox nuda.
	mod, err := r.runtime.InstantiateModule(ctx, r.compiled, wazero.NewModuleConfig().WithName(""))
	if err != nil {
		return nil, fmt.Errorf("istanza del modulo %q: %w", r.manifest.Name, err)
	}
	if mod.Memory() == nil {
		_ = mod.Close(ctx)
		return nil, fmt.Errorf("il modulo %q non esporta %q", r.manifest.Name, wasmMemoria)
	}
	return mod, nil
}

func (r *WasmRunner) Manifest() plugincontract.Manifest { return r.manifest }
func (r *WasmRunner) Runtime() Runtime                  { return RuntimeWasm }

// ApplicaAmbiti e' sempre falso: un modulo wasm senza WASI non tocca la rete,
// quindi non c'e' ambito di rete da applicare.
func (r *WasmRunner) ApplicaAmbiti() bool { return false }

// Execute serializza l'Input in JSON, lo passa a execute() del guest e
// deserializza l'Output. Istanza fresca per chiamata, chiusa a fine run.
func (r *WasmRunner) Execute(ctx context.Context, in plugincontract.Input) (plugincontract.Output, error) {
	ingresso, err := json.Marshal(in)
	if err != nil {
		return plugincontract.Output{}, fmt.Errorf("serializzazione input: %w", err)
	}
	mod, err := r.istanzia(ctx)
	if err != nil {
		return plugincontract.Output{}, err
	}
	defer mod.Close(ctx)

	exec := mod.ExportedFunction(wasmExecute)
	if exec == nil {
		return plugincontract.Output{}, fmt.Errorf("il modulo %q non esporta %q", r.manifest.Name, wasmExecute)
	}
	ptr, err := scriviGuest(ctx, mod, ingresso)
	if err != nil {
		return plugincontract.Output{}, err
	}
	ris, err := exec.Call(ctx, uint64(ptr), uint64(len(ingresso)))
	if err != nil {
		return plugincontract.Output{}, fmt.Errorf("execute() nel plugin %q: %w", r.manifest.Name, err)
	}
	uscita, err := leggiGuest(ctx, mod, ris[0])
	if err != nil {
		return plugincontract.Output{}, err
	}
	var out plugincontract.Output
	if len(uscita) > 0 {
		if err := json.Unmarshal(uscita, &out); err != nil {
			return plugincontract.Output{}, fmt.Errorf("output non valido dal plugin %q: %w", r.manifest.Name, err)
		}
	}
	return out, nil
}

// Close chiude il runtime wazero (e con esso istanze e modulo compilato).
func (r *WasmRunner) Close() error {
	if r.runtime == nil {
		return nil
	}
	return r.runtime.Close(context.Background())
}
