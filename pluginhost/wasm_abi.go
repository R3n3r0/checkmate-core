package pluginhost

import (
	"context"
	"fmt"

	"github.com/tetratelabs/wazero/api"
)

// ABI host<->guest WebAssembly. Semplice e indipendente dal linguaggio, cosi'
// un guest Rust (extern "C", target wasm32-unknown-unknown) o TinyGo la puo'
// implementare senza WASI. I payload sono JSON (gli stessi che viaggiano gia'
// fra i nodi del flow). Il guest esporta:
//
//	memory                      la memoria lineare (export standard)
//	alloc(len u32) -> ptr u32   alloca len byte e ritorna il puntatore
//	dealloc(ptr u32, len u32)   libera (facoltativo, chiamato se presente)
//	manifest() -> u64           JSON del manifest, impacchettato ptr<<32|len
//	execute(ptr u32, len u32)   -> u64  JSON Output da JSON Input [ptr,len)
//
// Il valore impacchettato mette il puntatore nei 32 bit alti e la lunghezza
// nei 32 bassi: una funzione wasm ritorna un solo i64.
const (
	wasmMemoria  = "memory"
	wasmAlloc    = "alloc"
	wasmDealloc  = "dealloc"
	wasmManifest = "manifest"
	wasmExecute  = "execute"
)

// spacchetta divide il valore di ritorno nei suoi puntatore e lunghezza.
func spacchetta(v uint64) (ptr, lung uint32) {
	return uint32(v >> 32), uint32(v)
}

// scriviGuest alloca spazio nel guest e vi copia dati, ritornando il puntatore.
// Il chiamante possiede la deallocazione (di norma la fa il guest a fine call).
func scriviGuest(ctx context.Context, mod api.Module, dati []byte) (uint32, error) {
	alloc := mod.ExportedFunction(wasmAlloc)
	if alloc == nil {
		return 0, fmt.Errorf("il modulo non esporta %q", wasmAlloc)
	}
	ris, err := alloc.Call(ctx, uint64(len(dati)))
	if err != nil {
		return 0, fmt.Errorf("alloc nel guest: %w", err)
	}
	ptr := uint32(ris[0])
	if !mod.Memory().Write(ptr, dati) {
		return 0, fmt.Errorf("scrittura di %d byte fuori dalla memoria del guest", len(dati))
	}
	return ptr, nil
}

// leggiGuest legge dalla memoria del guest il pacchetto (ptr,len) e ne ritorna
// una COPIA: la vista di wazero non sopravvive alla call successiva. Se il
// guest esporta dealloc, lo chiama per restituire lo spazio.
func leggiGuest(ctx context.Context, mod api.Module, pacchetto uint64) ([]byte, error) {
	ptr, lung := spacchetta(pacchetto)
	if lung == 0 {
		return nil, nil
	}
	vista, ok := mod.Memory().Read(ptr, lung)
	if !ok {
		return nil, fmt.Errorf("lettura di %d byte @%d fuori dalla memoria del guest", lung, ptr)
	}
	fuori := make([]byte, lung)
	copy(fuori, vista)
	if dealloc := mod.ExportedFunction(wasmDealloc); dealloc != nil {
		_, _ = dealloc.Call(ctx, uint64(ptr), uint64(lung))
	}
	return fuori, nil
}
