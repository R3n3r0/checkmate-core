//go:build !linux && !darwin

package pluginhost

import (
	"context"
	"fmt"

	"go-va-continous-scanner/plugincontract"
)

// PluginSymbol è mantenuto per coerenza d'API tra piattaforme.
const PluginSymbol = "Plugin"

// LoadSo non è disponibile: il pacchetto standard `plugin` supporta solo
// linux/darwin. Su altre piattaforme usare esclusivamente il SubprocessRunner.
func LoadSo(path string) (*SoRunner, error) {
	return nil, fmt.Errorf("runtime .so non supportato su questa piattaforma: usare il runtime subprocess")
}

// SoRunner è un tipo vuoto per far compilare i riferimenti su piattaforme non
// supportate; LoadSo ritorna sempre errore quindi non viene mai istanziato. I
// metodi esistono solo per soddisfare l'interfaccia Runner e non vengono mai
// invocati.
type SoRunner struct{}

func (r *SoRunner) Manifest() plugincontract.Manifest { return plugincontract.Manifest{} }
func (r *SoRunner) Runtime() Runtime                  { return RuntimeSo }
func (r *SoRunner) Execute(context.Context, plugincontract.Input) (plugincontract.Output, error) {
	return plugincontract.Output{}, fmt.Errorf("runtime .so non supportato su questa piattaforma")
}
func (r *SoRunner) Close() error { return nil }

// ApplicaAmbiti è falso come per il .so vero.
func (r *SoRunner) ApplicaAmbiti() bool { return false }
