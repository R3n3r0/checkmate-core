//go:build linux || darwin

package pluginhost

import (
	"context"
	"fmt"
	"plugin"

	"go-va-continous-scanner/plugincontract"
)

// PluginSymbol è il nome del simbolo che un plugin .so deve esportare. Nel
// plugin va dichiarato: `var Plugin plugincontract.Plugin = ...`.
const PluginSymbol = "Plugin"

// SoRunner esegue un plugin caricato come libreria nativa .so, IN-PROCESS.
//
// Attenzione: nessun isolamento. Un plugin .so gira con gli stessi privilegi
// dell'host e un segfault in codice C ne abbatte il processo. Da riservare a
// plugin fidati/firmati. Un panic Go durante Execute viene invece recuperato.
type SoRunner struct {
	manifest plugincontract.Manifest
	impl     plugincontract.Plugin
}

// LoadSo apre il .so al percorso indicato, ne estrae il simbolo Plugin e
// verifica la compatibilità di contratto.
func LoadSo(path string) (*SoRunner, error) {
	p, err := plugin.Open(path)
	if err != nil {
		return nil, fmt.Errorf("apertura .so %q: %w", path, err)
	}
	sym, err := p.Lookup(PluginSymbol)
	if err != nil {
		return nil, fmt.Errorf("simbolo %q non trovato in %q: %w", PluginSymbol, path, err)
	}
	// L'export `var Plugin plugincontract.Plugin` viene risolto come *plugincontract.Plugin.
	impl, ok := sym.(*plugincontract.Plugin)
	if !ok || impl == nil || *impl == nil {
		return nil, fmt.Errorf("simbolo %q in %q non è un plugincontract.Plugin valido", PluginSymbol, path)
	}
	m := (*impl).Manifest()
	if err := checkAPIVersion(m); err != nil {
		return nil, err
	}
	return &SoRunner{manifest: m, impl: *impl}, nil
}

func (r *SoRunner) Manifest() plugincontract.Manifest { return r.manifest }
func (r *SoRunner) Runtime() Runtime                  { return RuntimeSo }

func (r *SoRunner) Execute(ctx context.Context, in plugincontract.Input) (out plugincontract.Output, err error) {
	// Recupera un eventuale panic del plugin trasformandolo in errore.
	defer func() {
		if rec := recover(); rec != nil {
			err = fmt.Errorf("panic nel plugin %q: %v", r.manifest.Name, rec)
		}
	}()
	return r.impl.Execute(ctx, in)
}

// ApplicaAmbiti è sempre falso: un .so gira nel processo dell'host, dove un
// ambito di netguard del processo varrebbe per tutte le esecuzioni insieme.
// Con un team in "applica" il registry non lo esegue.
func (r *SoRunner) ApplicaAmbiti() bool { return false }

// Close non ha nulla da rilasciare: un .so non può essere scaricato.
func (r *SoRunner) Close() error { return nil }
