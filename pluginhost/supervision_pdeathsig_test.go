//go:build unix

package pluginhost

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"go-va-continous-scanner/logger"
	"go-va-continous-scanner/plugincontract"
)

// Variabili per il processo "host" ausiliario di TestPluginMuoreConLHost.
const (
	helperHostEnv   = "GOVA_TEST_HELPER_HOST"
	helperPluginEnv = "GOVA_TEST_HELPER_PLUGIN"
	helperRootEnv   = "GOVA_TEST_HELPER_ROOT"
)

// TestHelperHost non è un vero test: è il corpo del processo host ausiliario
// lanciato da TestPluginMuoreConLHost. Carica il plugin, stampa il pid e
// resta in attesa di essere ucciso.
func TestHelperHost(t *testing.T) {
	if os.Getenv(helperHostEnv) != "1" {
		t.Skip("processo ausiliario, non un test a sé")
	}
	logger.InitLogger()
	limits := testLimits()
	limits.RootDir = os.Getenv(helperRootEnv)
	r, err := LoadSubprocessWithLimits(os.Getenv(helperPluginEnv), limits)
	if err != nil {
		fmt.Println("ERR", err)
		os.Exit(1)
	}
	// Il plugin deve essere occupato: uno inattivo uscirebbe comunque da sé
	// alla chiusura di stdin, e il test non dimostrerebbe nulla su Pdeathsig.
	pid := currentPid(r)
	go r.Execute(context.Background(), plugincontract.Input{Data: map[string]any{"mode": "hang"}})
	time.Sleep(300 * time.Millisecond)
	fmt.Println("PID", pid)
	time.Sleep(time.Hour)
}

// TestPluginMuoreConLHost verifica Pdeathsig: se l'host viene ucciso senza
// poter chiudere i plugin, i plugin muoiono con lui invece di restare orfani.
func TestPluginMuoreConLHost(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Pdeathsig disponibile solo su Linux")
	}
	if os.Getenv(helperHostEnv) == "1" {
		t.Skip("dentro il processo ausiliario")
	}
	bin := buildTestPlugin(t, misbehavingPluginSource)

	run := func(t *testing.T, rootDir string) {
		cmd := exec.Command(os.Args[0], "-test.run=^TestHelperHost$", "-test.v")
		cmd.Env = append(os.Environ(), helperHostEnv+"=1", helperPluginEnv+"="+bin, helperRootEnv+"="+rootDir)
		stdout, err := cmd.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()

		pid := 0
		sc := bufio.NewScanner(stdout)
		for sc.Scan() {
			if v, ok := strings.CutPrefix(sc.Text(), "PID "); ok {
				pid, _ = strconv.Atoi(v)
				break
			}
			if strings.HasPrefix(sc.Text(), "ERR ") {
				t.Fatalf("host ausiliario: %s", sc.Text())
			}
		}
		if pid == 0 {
			t.Fatal("l'host ausiliario non ha riportato il pid del plugin")
		}
		go io.Copy(io.Discard, stdout)

		if err := cmd.Process.Kill(); err != nil {
			t.Fatal(err)
		}
		_ = cmd.Wait()
		waitGone(t, pid, 5*time.Second)
	}

	t.Run("senza rootfs", func(t *testing.T) { run(t, "") })
	t.Run("con rootfs", func(t *testing.T) {
		requireIsolation(t)
		root := t.TempDir()
		if err := os.Chmod(root, 0o755); err != nil {
			t.Fatal(err)
		}
		run(t, root)
	})
}
