package pluginhost

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
)

// Plugin sonda che riporta ciò che vede del filesystem: serve a verificare che
// il chroot sia davvero applicato, non solo configurato. Dichiara anche una
// dipendenza di sistema, così si prova il controllo su Manifest.Requires.
const rootfsProbeSource = `package main

import (
	"context"
	"os"
	"strings"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugincontract/serve"
)

type probe struct{}

func (probe) Manifest() plugincontract.Manifest {
	m := plugincontract.Manifest{
		Name:       "rootfs-probe",
		Version:    "0.0.1",
		APIVersion: plugincontract.APIVersion,
		Category:   plugincontract.CategoryScan,
	}
	if os.Getenv("PROBE_REQUIRES") != "" {
		m.Requires = []string{os.Getenv("PROBE_REQUIRES")}
	}
	return m
}

func (probe) Execute(_ context.Context, in plugincontract.Input) (plugincontract.Output, error) {
	names := []any{}
	if entries, err := os.ReadDir("/"); err == nil {
		for _, e := range entries {
			names = append(names, e.Name())
		}
	}
	// Il file marcatore esiste solo dentro il rootfs preparato dal test.
	_, markerErr := os.Stat("/marcatore-rootfs")

	// Stato di /proc: presente e leggibile? E quanti processi ci sono dentro?
	_, exeErr := os.Readlink("/proc/self/exe")
	_, netErr := os.ReadFile("/proc/net/route")
	pids := 0
	if entries, err := os.ReadDir("/proc"); err == nil {
		for _, e := range entries {
			if n := e.Name(); n != "" && n[0] >= '0' && n[0] <= '9' {
				pids++
			}
		}
	}

	// Identità e privilegi effettivi: il plugin non deve restare root.
	capEff := ""
	if status, err := os.ReadFile("/proc/self/status"); err == nil {
		for _, line := range strings.Split(string(status), "\n") {
			if v, ok := strings.CutPrefix(line, "CapEff:"); ok {
				capEff = strings.TrimSpace(v)
			}
		}
	}
	env := []any{}
	for _, kv := range os.Environ() {
		env = append(env, kv)
	}

	return plugincontract.Output{Data: map[string]any{
		"uid":        os.Getuid(),
		"cap_eff":    capEff,
		"env":        env,
		"root":       names,
		"has_marker": markerErr == nil,
		"proc_exe":   exeErr == nil,
		"proc_net":   netErr == nil,
		"proc_pids":  pids,
	}}, nil
}

func main() { serve.Serve(probe{}) }
`

// buildRootfsProbe compila la sonda dentro il modulo corrente.
func buildRootfsProbe(t *testing.T) string {
	t.Helper()
	return buildProbe(t, rootfsProbeSource)
}

// buildProbe compila un plugin sonda statico dal sorgente indicato.
func buildProbe(t *testing.T, source string) string {
	t.Helper()
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("toolchain go non disponibile")
	}
	moduleRoot, err := filepath.Abs("..")
	if err != nil {
		t.Fatalf("root modulo: %v", err)
	}
	srcDir, err := os.MkdirTemp(filepath.Join(moduleRoot, "pluginhost"), "rootfsprobe")
	if err != nil {
		t.Fatalf("dir sorgente: %v", err)
	}
	t.Cleanup(func() { os.RemoveAll(srcDir) })

	srcFile := filepath.Join(srcDir, "main.go")
	if err := os.WriteFile(srcFile, []byte(source), 0o600); err != nil {
		t.Fatalf("scrittura sorgente: %v", err)
	}
	binPath := filepath.Join(t.TempDir(), "probe")
	cmd := exec.Command("go", "build", "-o", binPath, srcFile)
	cmd.Dir = moduleRoot
	// Statico: dentro un rootfs vuoto non ci sono librerie di sistema da caricare.
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("compilazione della sonda fallita: %v\n%s", err, out)
	}
	return binPath
}

// requireIsolation salta il test se l'ambiente non permette chroot/namespace.
func requireIsolation(t *testing.T) {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("isolamento con namespace disponibile solo su Linux")
	}
	if os.Geteuid() != 0 {
		t.Skip("chroot e namespace richiedono privilegi (root o CAP_SYS_ADMIN)")
	}
}

// asMissingRequirements è errors.As specializzato, tenuto qui per non
// appesantire ogni chiamata nei test.
func asMissingRequirements(err error, target **MissingRequirementsError) bool {
	return errors.As(err, target)
}
