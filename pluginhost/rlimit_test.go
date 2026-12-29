package pluginhost

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"go-va-continous-scanner/logger"
	"go-va-continous-scanner/plugincontract"
)

// Sorgente di un plugin minimo, compilato al volo dal test. Serve un vero
// binario Go: il punto della verifica è proprio che il runtime Go riesca a
// partire sotto i limiti di risorse imposti dal sandbox.
const probePluginSource = `package main

import (
	"context"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugincontract/serve"
)

type probe struct{}

func (probe) Manifest() plugincontract.Manifest {
	return plugincontract.Manifest{
		Name:       "probe",
		Version:    "0.0.1",
		APIVersion: plugincontract.APIVersion,
		Category:   plugincontract.CategoryScan,
	}
}

func (probe) Execute(_ context.Context, in plugincontract.Input) (plugincontract.Output, error) {
	return plugincontract.Output{Data: map[string]any{"echo": in.Data["value"]}}, nil
}

func main() { serve.Serve(probe{}) }
`

// buildProbePlugin compila il plugin sonda dentro il modulo corrente e ne
// ritorna il percorso.
func buildProbePlugin(t *testing.T) string {
	t.Helper()

	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("toolchain go non disponibile")
	}

	// La root del modulo: il package pluginhost sta un livello sotto.
	moduleRoot, err := filepath.Abs("..")
	if err != nil {
		t.Fatalf("risoluzione root modulo: %v", err)
	}

	// Il sorgente deve stare dentro il modulo per poterne importare i package.
	srcDir, err := os.MkdirTemp(filepath.Join(moduleRoot, "pluginhost"), "probeplugin")
	if err != nil {
		t.Fatalf("creazione dir sorgente: %v", err)
	}
	t.Cleanup(func() { os.RemoveAll(srcDir) })

	srcFile := filepath.Join(srcDir, "main.go")
	if err := os.WriteFile(srcFile, []byte(probePluginSource), 0o600); err != nil {
		t.Fatalf("scrittura sorgente: %v", err)
	}

	binPath := filepath.Join(t.TempDir(), "probe")
	cmd := exec.Command("go", "build", "-o", binPath, srcFile)
	cmd.Dir = moduleRoot
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("compilazione del plugin sonda fallita: %v\n%s", err, out)
	}
	return binPath
}

// TestSubprocessStartsUnderDefaultLimits è la regressione del bug per cui ogni
// plugin subprocess moriva all'avvio con "failed to reserve page summary
// memory": il sandbox limitava RLIMIT_AS, ma il runtime Go riserva all'avvio
// un'arena virtuale PROT_NONE molto più grande del limite, pur non allocando
// memoria reale. Il limite di memoria deve contenere l'heap senza impedire
// l'avvio del processo.
func TestSubprocessStartsUnderDefaultLimits(t *testing.T) {
	logger.InitLogger()

	binPath := buildProbePlugin(t)

	limits := DefaultLimits()
	if limits.MemoryMB <= 0 {
		t.Fatal("i limiti di default devono imporre un tetto di memoria")
	}

	runner, err := LoadSubprocessWithLimits(binPath, limits)
	if err != nil {
		t.Fatalf("il plugin non parte sotto i limiti di default (MemoryMB=%d): %v", limits.MemoryMB, err)
	}
	defer runner.Close()

	if got := runner.Manifest().Name; got != "probe" {
		t.Fatalf("manifest inatteso: %q", got)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	out, err := runner.Execute(ctx, plugincontract.Input{Data: map[string]any{"value": "ok"}})
	if err != nil {
		t.Fatalf("esecuzione fallita: %v", err)
	}
	if out.Data["echo"] != "ok" {
		t.Fatalf("output inatteso: %#v", out.Data)
	}
}

// TestDefaultLimitsDaAmbiente: PLUGIN_MEMORY_MB, PLUGIN_CPU_SECONDS e
// PLUGIN_FILE_SIZE_MB cambiano i limiti di default; un valore non valido
// lascia il default, 0 toglie il limite.
func TestDefaultLimitsDaAmbiente(t *testing.T) {
	t.Setenv("PLUGIN_MEMORY_MB", "")
	t.Setenv("PLUGIN_CPU_SECONDS", "")
	t.Setenv("PLUGIN_FILE_SIZE_MB", "")
	l := DefaultLimits()
	if l.MemoryMB != defaultMemoryMB || l.CPUSeconds != defaultCPUSeconds || l.MaxFileSizeMB != defaultFileSizeMB {
		t.Fatalf("default: memoria %d, CPU %d, file %d", l.MemoryMB, l.CPUSeconds, l.MaxFileSizeMB)
	}

	t.Setenv("PLUGIN_MEMORY_MB", "2048")
	t.Setenv("PLUGIN_CPU_SECONDS", "0")
	t.Setenv("PLUGIN_FILE_SIZE_MB", "4096")
	l = DefaultLimits()
	if l.MemoryMB != 2048 || l.CPUSeconds != 0 || l.MaxFileSizeMB != 4096 {
		t.Fatalf("da ambiente: memoria %d, CPU %d, file %d", l.MemoryMB, l.CPUSeconds, l.MaxFileSizeMB)
	}

	t.Setenv("PLUGIN_MEMORY_MB", "-1")
	t.Setenv("PLUGIN_CPU_SECONDS", "molti")
	t.Setenv("PLUGIN_FILE_SIZE_MB", "1.5")
	l = DefaultLimits()
	if l.MemoryMB != defaultMemoryMB || l.CPUSeconds != defaultCPUSeconds || l.MaxFileSizeMB != defaultFileSizeMB {
		t.Fatalf("valori non validi: memoria %d, CPU %d, file %d", l.MemoryMB, l.CPUSeconds, l.MaxFileSizeMB)
	}
}
