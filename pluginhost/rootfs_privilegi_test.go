package pluginhost

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"go-va-continous-scanner/logger"
	"go-va-continous-scanner/plugincontract"
)

// TestCopyExecutableNonSegueLink verifica che un link simbolico lasciato al
// posto di /plugin.bin (per esempio dal plugin stesso, che nel rootfs può
// scrivere) non faccia scrivere il binario fuori dal rootfs.
func TestCopyExecutableNonSegueLink(t *testing.T) {
	rootDir := t.TempDir()
	fuori := filepath.Join(t.TempDir(), "file-dell-host")
	if err := os.WriteFile(fuori, []byte("originale"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(fuori, filepath.Join(rootDir, "plugin.bin")); err != nil {
		t.Skipf("symlink non disponibili: %v", err)
	}
	src := filepath.Join(t.TempDir(), "binario")
	if err := os.WriteFile(src, []byte("nuovo binario"), 0o600); err != nil {
		t.Fatal(err)
	}

	inner, err := prepareRootfs(rootDir, src)
	if err != nil {
		t.Fatalf("prepareRootfs: %v", err)
	}
	if inner != rootfsPluginPath {
		t.Fatalf("percorso interno inatteso: %q", inner)
	}

	if got, _ := os.ReadFile(fuori); string(got) != "originale" {
		t.Fatalf("il file fuori dal rootfs è stato sovrascritto: %q", got)
	}
	dst := filepath.Join(rootDir, "plugin.bin")
	info, err := os.Lstat(dst)
	if err != nil {
		t.Fatal(err)
	}
	if !info.Mode().IsRegular() {
		t.Fatalf("plugin.bin non è un file regolare: %v", info.Mode())
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o755 {
		t.Fatalf("permessi inattesi: %v", info.Mode().Perm())
	}
	if got, _ := os.ReadFile(dst); string(got) != "nuovo binario" {
		t.Fatalf("contenuto inatteso: %q", got)
	}
	// Nessun temporaneo deve restare nel rootfs.
	entries, _ := os.ReadDir(rootDir)
	if len(entries) != 1 {
		t.Fatalf("attesa solo plugin.bin nel rootfs, trovati %d elementi", len(entries))
	}
}

// TestPluginNelRootfsNonERoot verifica che nel rootfs il plugin lasci i
// privilegi: uid non privilegiato e nessuna capability effettiva. Un plugin
// che restasse root uscirebbe dal chroot con poco.
func TestPluginNelRootfsNonERoot(t *testing.T) {
	logger.InitLogger()
	requireIsolation(t)

	binPath := buildRootfsProbe(t)
	limits := DefaultLimits()
	limits.RootDir = t.TempDir()
	if err := os.Chmod(limits.RootDir, 0o755); err != nil {
		t.Fatal(err)
	}

	runner, err := LoadSubprocessWithLimits(binPath, limits)
	if err != nil {
		t.Fatalf("avvio con rootfs: %v", err)
	}
	defer runner.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	out, err := runner.Execute(ctx, plugincontract.Input{})
	if err != nil {
		t.Fatalf("esecuzione: %v", err)
	}
	if uid := out.Data["uid"].(float64); int(uid) != limits.UID {
		t.Errorf("il plugin gira con uid %v, atteso %d", uid, limits.UID)
	}
	if c := out.Data["cap_eff"]; c != "0000000000000000" {
		t.Errorf("capability effettive del plugin: %v, attese nessuna", c)
	}
}

// TestAmbienteFiltrato verifica che il plugin non erediti i segreti
// dell'host, e che riceva solo le variabili autorizzate.
func TestAmbienteFiltrato(t *testing.T) {
	logger.InitLogger()
	binPath := buildRootfsProbe(t)

	t.Setenv("DB_PASSWORD", "segreto-host")
	t.Setenv("NOTIFY_TOKEN", "autorizzato")
	t.Setenv("PLUGIN_ENV_ALLOW", "NOTIFY_*")

	runner, err := LoadSubprocessWithLimits(binPath, DefaultLimits())
	if err != nil {
		t.Fatalf("avvio: %v", err)
	}
	defer runner.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	out, err := runner.Execute(ctx, plugincontract.Input{})
	if err != nil {
		t.Fatalf("esecuzione: %v", err)
	}
	env := map[string]bool{}
	for _, kv := range out.Data["env"].([]any) {
		env[kv.(string)] = true
	}
	if env["DB_PASSWORD=segreto-host"] {
		t.Error("il plugin ha ricevuto DB_PASSWORD dell'host")
	}
	if !env["NOTIFY_TOKEN=autorizzato"] {
		t.Error("il plugin non ha ricevuto la variabile autorizzata con NOTIFY_*")
	}
}
