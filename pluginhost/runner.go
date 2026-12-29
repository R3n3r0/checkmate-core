// Package pluginhost è il lato host del sistema di plugin: carica i plugin,
// ne conserva il manifest e li esegue, astraendo il runtime concreto dietro
// l'interfaccia Runner.
//
// Ci sono due runtime, scelti in base al livello di fiducia del plugin:
//
//   - SoRunner: carica un plugin come libreria nativa (.so) IN-PROCESS. Veloce,
//     nessun overhead di IPC, ma nessun isolamento: da usare solo per plugin
//     fidati/firmati (modello "verified/fast").
//   - SubprocessRunner: esegue il plugin come processo separato e comunica via
//     stdio. Isolato e crash-safe: è il default, adatto anche a plugin non
//     revisionati installati a runtime.
//   - WasmRunner: esegue un modulo WebAssembly (wazero, host puro-Go) in una
//     sandbox a memoria lineare, SENZA WASI: il modulo non ha alcun accesso a
//     rete o disco: per costruzione. Riservato ai plugin SENZA effetti (puro
//     calcolo: analizzatori, regole, correlatori). Portabile e scrivibile in
//     qualunque linguaggio (Rust, TinyGo, ...): è il runtime per l'estensione
//     di terze parti.
//
// Tutti implementano Runner, quindi il resto del sistema (registry, engine
// del flow, controller HTTP) non sa e non deve sapere quale runtime è in uso.
package pluginhost

import (
	"context"

	"go-va-continous-scanner/plugincontract"
)

// Runtime identifica il meccanismo con cui un plugin viene eseguito.
type Runtime string

const (
	RuntimeSo         Runtime = "so"         // in-process, .so nativo (fidato)
	RuntimeSubprocess Runtime = "subprocess" // processo isolato (default)
	RuntimeWasm       Runtime = "wasm"       // modulo WebAssembly sandboxato (senza effetti)
)

// Runner è l'astrazione uniforme su un plugin caricato, qualunque sia il suo
// runtime. Rispecchia plugincontract.Plugin, più il ciclo di vita (Close).
type Runner interface {
	// Manifest ritorna il manifest del plugin (tipicamente in cache dopo il load).
	Manifest() plugincontract.Manifest
	// Runtime indica con quale meccanismo gira questo plugin.
	Runtime() Runtime
	// Execute esegue il plugin rispettando la cancellazione/timeout di ctx.
	Execute(ctx context.Context, in plugincontract.Input) (plugincontract.Output, error)
	// Close rilascia le risorse (es. termina il subprocess). Idempotente.
	Close() error
}

// checkAPIVersion valida la compatibilità del contratto: è la barriera comune a
// tutti i runtime contro plugin costruiti su una APIVersion diversa.
func checkAPIVersion(m plugincontract.Manifest) error {
	if m.APIVersion != plugincontract.APIVersion {
		return &IncompatibleError{Name: m.Name, Got: m.APIVersion, Want: plugincontract.APIVersion}
	}
	return nil
}

// IncompatibleError segnala un plugin costruito su una versione di contratto
// diversa da quella dell'host.
type IncompatibleError struct {
	Name string
	Got  int
	Want int
}

func (e *IncompatibleError) Error() string {
	return "plugin \"" + e.Name + "\": api_version incompatibile (plugin=" +
		itoa(e.Got) + ", host=" + itoa(e.Want) + ")"
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	neg := i < 0
	if neg {
		i = -i
	}
	var b [20]byte
	pos := len(b)
	for i > 0 {
		pos--
		b[pos] = byte('0' + i%10)
		i /= 10
	}
	if neg {
		pos--
		b[pos] = '-'
	}
	return string(b[pos:])
}
