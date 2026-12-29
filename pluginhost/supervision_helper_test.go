//go:build unix

package pluginhost

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"syscall"
	"testing"
	"time"

	"go-va-continous-scanner/plugincontract"
)

// Plugin che si comporta male a comando: serve a verificare che l'host resti
// in piedi e torni operativo qualunque cosa faccia il plugin. Il comportamento
// si sceglie con Input.Data["mode"].
const misbehavingPluginSource = `package main

import (
	"bytes"
	"context"
	"os"
	"strings"
	"syscall"
	"time"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugincontract/serve"
)

type p struct{}

func (p) Manifest() plugincontract.Manifest {
	return plugincontract.Manifest{
		Name:       "misbehaving",
		Version:    "0.0.1",
		APIVersion: plugincontract.APIVersion,
		Category:   plugincontract.CategoryScan,
	}
}

func (p) Execute(_ context.Context, in plugincontract.Input) (plugincontract.Output, error) {
	switch in.Data["mode"] {
	case "hang":
		time.Sleep(time.Hour)
	case "crash":
		os.Exit(3)
	case "big":
		// Una "risposta" enorme senza mai andare a capo.
		os.Stdout.Write(bytes.Repeat([]byte("x"), 8<<20))
		time.Sleep(time.Hour)
	case "stderr":
		// Una riga di stderr lunghissima e poi tante righe normali: se l'host
		// smettesse di leggere, la pipe si riempirebbe e il plugin si
		// bloccherebbe qui, senza mai rispondere.
		os.Stderr.Write(bytes.Repeat([]byte("y"), 3<<20))
		os.Stderr.Write([]byte("\n"))
		os.Stderr.Write([]byte(strings.Repeat("riga normale\n", 10000)))
	case "limits":
		var nofile, fsize syscall.Rlimit
		syscall.Getrlimit(syscall.RLIMIT_NOFILE, &nofile)
		syscall.Getrlimit(syscall.RLIMIT_FSIZE, &fsize)
		return plugincontract.Output{Data: map[string]any{
			"nofile": float64(nofile.Max), "fsize": float64(fsize.Max),
			"nofile_cur": float64(nofile.Cur),
		}}, nil
	}
	return plugincontract.Output{Data: map[string]any{"pid": os.Getpid()}}, nil
}

func main() { serve.Serve(p{}) }
`

// buildTestPlugin compila il sorgente indicato dentro il modulo corrente, in
// modo statico così da poter girare anche in un rootfs vuoto.
func buildTestPlugin(t *testing.T, src string) string {
	t.Helper()
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("toolchain go non disponibile")
	}
	if runtime.GOOS == "windows" {
		t.Skip("plugin subprocess di test non supportati su windows")
	}
	moduleRoot, err := filepath.Abs("..")
	if err != nil {
		t.Fatalf("root modulo: %v", err)
	}
	srcDir, err := os.MkdirTemp(filepath.Join(moduleRoot, "pluginhost"), "testplugin")
	if err != nil {
		t.Fatalf("dir sorgente: %v", err)
	}
	t.Cleanup(func() { os.RemoveAll(srcDir) })
	srcFile := filepath.Join(srcDir, "main.go")
	if err := os.WriteFile(srcFile, []byte(src), 0o600); err != nil {
		t.Fatalf("scrittura sorgente: %v", err)
	}
	binPath := filepath.Join(t.TempDir(), "plugin")
	cmd := exec.Command("go", "build", "-o", binPath, srcFile)
	cmd.Dir = moduleRoot
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("compilazione del plugin di test fallita: %v\n%s", err, out)
	}
	return binPath
}

// testLimits sono limiti stretti sui tempi, per test rapidi.
func testLimits() Limits {
	l := DefaultLimits()
	l.StartupTimeout = 10 * time.Second
	return l
}

func callMode(r *SubprocessRunner, timeout time.Duration, mode string) (plugincontract.Output, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return r.Execute(ctx, plugincontract.Input{Data: map[string]any{"mode": mode}})
}

// currentPid ritorna il pid host del processo corrente del plugin, 0 se morto.
func currentPid(r *SubprocessRunner) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.proc == nil {
		return 0
	}
	return r.proc.cmd.Process.Pid
}

// processGone indica se il pid non esiste più (o è solo uno zombie, che
// fuori dal nostro controllo nessuno raccoglie).
func processGone(pid int) bool {
	if err := syscall.Kill(pid, 0); errors.Is(err, syscall.ESRCH) {
		return true
	}
	if stat, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid)); err == nil {
		if i := bytes.LastIndexByte(stat, ')'); i > 0 && i+2 < len(stat) && stat[i+2] == 'Z' {
			return true
		}
	}
	return false
}

func waitGone(t *testing.T, pid int, within time.Duration) {
	t.Helper()
	deadline := time.Now().Add(within)
	for !processGone(pid) {
		if time.Now().After(deadline) {
			t.Fatalf("il processo %d è ancora vivo dopo %s", pid, within)
		}
		time.Sleep(20 * time.Millisecond)
	}
}
