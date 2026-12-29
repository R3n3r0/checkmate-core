package pluginhost

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"go-va-continous-scanner/logger"
	"go-va-continous-scanner/plugincontract"
)

// TestRootfsIsolation verifica che un plugin con rootfs veda SOLO il proprio
// rootfs: è la garanzia che le sue dipendenze di sistema possano stare lì senza
// che l'host venga toccato, e che dal plugin l'host non sia raggiungibile.
func TestRootfsIsolation(t *testing.T) {
	logger.InitLogger()
	requireIsolation(t)

	binPath := buildRootfsProbe(t)

	rootDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(rootDir, "marcatore-rootfs"), []byte("x"), 0o600); err != nil {
		t.Fatalf("marcatore: %v", err)
	}

	limits := DefaultLimits()
	limits.RootDir = rootDir

	runner, err := LoadSubprocessWithLimits(binPath, limits)
	if err != nil {
		t.Fatalf("avvio con rootfs fallito: %v", err)
	}
	defer runner.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	out, err := runner.Execute(ctx, plugincontract.Input{})
	if err != nil {
		t.Fatalf("esecuzione: %v", err)
	}

	if out.Data["has_marker"] != true {
		t.Error("il plugin non vede il rootfs preparato: chroot non applicato")
	}

	// La radice vista dal plugin deve essere quella del rootfs, non quella
	// dell'host: nessuna traccia delle directory di sistema.
	names := map[string]bool{}
	for _, n := range out.Data["root"].([]any) {
		names[n.(string)] = true
	}
	for _, hostDir := range []string{"etc", "home", "usr", "var", "root"} {
		if names[hostDir] {
			t.Errorf("il plugin vede /%s dell'host: il chroot non sta isolando", hostDir)
		}
	}
	if !names["marcatore-rootfs"] {
		t.Errorf("radice inattesa dal plugin: %v", out.Data["root"])
	}
}

// TestProcMontatoNelRootfs verifica che il trampolino monti /proc dentro il
// rootfs: senza, restano fuori uso /proc/self/exe, /proc/net/* e la lettura dei
// parametri del kernel, e gli strumenti che li usano non funzionano.
//
// Verifica anche che /proc NON diventi una finestra sull'host: grazie al PID
// namespace il plugin deve vedere solo i propri processi.
func TestProcMontatoNelRootfs(t *testing.T) {
	logger.InitLogger()
	requireIsolation(t)

	binPath := buildRootfsProbe(t)

	limits := DefaultLimits()
	limits.RootDir = t.TempDir()
	if !limits.MountProc {
		t.Fatal("i limiti di default devono montare /proc quando c'è un rootfs")
	}

	runner, err := LoadSubprocessWithLimits(binPath, limits)
	if err != nil {
		t.Fatalf("avvio con /proc montato fallito: %v", err)
	}
	defer runner.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	out, err := runner.Execute(ctx, plugincontract.Input{})
	if err != nil {
		t.Fatalf("esecuzione: %v", err)
	}

	if out.Data["proc_exe"] != true {
		t.Error("/proc/self/exe non leggibile: /proc non risulta montato")
	}
	if out.Data["proc_net"] != true {
		t.Error("/proc/net/route non leggibile: /proc non risulta montato")
	}

	// Il chroot deve restare in piedi: /proc non è una scorciatoia verso l'host.
	names := map[string]bool{}
	for _, n := range out.Data["root"].([]any) {
		names[n.(string)] = true
	}
	for _, hostDir := range []string{"etc", "home", "usr", "var", "root"} {
		if names[hostDir] {
			t.Errorf("il plugin vede /%s dell'host anche con /proc montato", hostDir)
		}
	}

	// Nel PID namespace il plugin è solo: l'host ha ben più di una manciata di
	// processi, quindi un numero alto significherebbe che sta guardando fuori.
	pids, ok := out.Data["proc_pids"].(float64)
	if !ok {
		t.Fatalf("conteggio processi non riportato: %#v", out.Data["proc_pids"])
	}
	if pids == 0 {
		t.Error("nessun processo in /proc: il mount non sembra funzionante")
	}
	if pids > 5 {
		t.Errorf("il plugin vede %v processi: il PID namespace non sta isolando", pids)
	}
}

// TestProcDisattivabile verifica che si possa rinunciare a /proc mantenendo il
// resto dell'isolamento, per chi vuole il rootfs più spoglio possibile.
func TestProcDisattivabile(t *testing.T) {
	logger.InitLogger()
	requireIsolation(t)

	binPath := buildRootfsProbe(t)

	limits := DefaultLimits()
	limits.RootDir = t.TempDir()
	limits.MountProc = false

	runner, err := LoadSubprocessWithLimits(binPath, limits)
	if err != nil {
		t.Fatalf("avvio senza /proc fallito: %v", err)
	}
	defer runner.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	out, err := runner.Execute(ctx, plugincontract.Input{})
	if err != nil {
		t.Fatalf("esecuzione: %v", err)
	}
	if out.Data["proc_exe"] != false || out.Data["proc_net"] != false {
		t.Error("con MountProc=false /proc non doveva essere disponibile")
	}
}
