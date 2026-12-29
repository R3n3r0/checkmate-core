//go:build linux

package pluginhost

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"go-va-continous-scanner/logger"
	"go-va-continous-scanner/plugincontract"
)

// Sonda che prova le operazioni che il sandbox deve impedire e riporta l'esito
// di ciascuna, più lo stato seccomp e il cgroup in cui si trova.
const syscallProbeSource = `package main

import (
	"context"
	"os"
	"strings"
	"syscall"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugincontract/serve"
)

type probe struct{}

func (probe) Manifest() plugincontract.Manifest {
	return plugincontract.Manifest{Name: "syscall-probe", Version: "0.0.1",
		APIVersion: plugincontract.APIVersion, Category: plugincontract.CategoryScan}
}

func errno(err error) string {
	if err == nil {
		return "ok"
	}
	return err.Error()
}

func (probe) Execute(_ context.Context, _ plugincontract.Input) (plugincontract.Output, error) {
	seccomp := ""
	if status, err := os.ReadFile("/proc/self/status"); err == nil {
		for _, line := range strings.Split(string(status), "\n") {
			if v, ok := strings.CutPrefix(line, "Seccomp:"); ok {
				seccomp = strings.TrimSpace(v)
			}
		}
	}
	cgroup, _ := os.ReadFile("/proc/self/cgroup")
	_, _, e := syscall.RawSyscall(syscall.SYS_UNSHARE, syscall.CLONE_NEWUSER, 0, 0)
	var unshare error
	if e != 0 {
		unshare = e
	}
	_, _, e = syscall.RawSyscall(syscall.SYS_PTRACE, syscall.PTRACE_TRACEME, 0, 0)
	var ptrace error
	if e != 0 {
		ptrace = e
	}
	// Il rootfs del test è vuoto: il punto di mount va creato.
	_ = os.MkdirAll("/mnt", 0o755)
	mount := syscall.Mount("tmpfs", "/mnt", "tmpfs", 0, "")
	return plugincontract.Output{Data: map[string]any{
		"seccomp": seccomp,
		"cgroup":  strings.TrimSpace(string(cgroup)),
		"unshare": errno(unshare),
		"ptrace":  errno(ptrace),
		"mount":   errno(mount),
	}}, nil
}

func main() { serve.Serve(probe{}) }
`

func runSyscallProbe(t *testing.T, limits Limits) map[string]any {
	t.Helper()
	binPath := buildProbe(t, syscallProbeSource)
	if limits.RootDir == "" {
		limits.RootDir = t.TempDir()
		if err := os.Chmod(limits.RootDir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	runner, err := LoadSubprocessWithLimits(binPath, limits)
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
	return out.Data
}

// TestSeccompNegaLeSyscallPericolose verifica che il filtro sia installato e
// che neghi davvero unshare, ptrace e mount, anche a un plugin che resta root
// (il caso di nmap -O con PLUGIN_UID=0).
func TestSeccompNegaLeSyscallPericolose(t *testing.T) {
	logger.InitLogger()
	requireIsolation(t)
	if !seccompSupported {
		t.Skip("seccomp non supportato su questa architettura")
	}

	limits := DefaultLimits()
	limits.Seccomp = true
	limits.UID, limits.GID = 0, 0
	data := runSyscallProbe(t, limits)
	if data["seccomp"] != "2" {
		t.Errorf("Seccomp: %v, atteso 2 (filtro)", data["seccomp"])
	}
	for _, k := range []string{"unshare", "ptrace", "mount"} {
		if data[k] != "operation not permitted" {
			t.Errorf("%s: %v, atteso EPERM", k, data[k])
		}
	}

	// Controllo positivo: senza filtro, da root, le stesse chiamate passano.
	// Senza questo il test sopra non distinguerebbe il filtro da un ambiente
	// che le nega comunque.
	limits.Seccomp = false
	data = runSyscallProbe(t, limits)
	if data["seccomp"] != "0" {
		t.Errorf("Seccomp senza filtro: %v, atteso 0", data["seccomp"])
	}
	if data["mount"] != "ok" || data["ptrace"] != "ok" {
		t.Errorf("senza filtro mount=%v ptrace=%v, attesi ok: il controllo positivo non regge", data["mount"], data["ptrace"])
	}
}

// TestCgroupPidsMax verifica che con CgroupParent il plugin nasca nel suo
// cgroup, con pids.max impostato, e che il cgroup sparisca alla chiusura.
func TestCgroupPidsMax(t *testing.T) {
	logger.InitLogger()
	requireIsolation(t)
	parent := os.Getenv("TEST_CGROUP_PARENT")
	if parent == "" {
		t.Skip("TEST_CGROUP_PARENT non impostato: serve un cgroup v2 delegato e vuoto")
	}

	limits := DefaultLimits()
	limits.CgroupParent = parent
	limits.MaxPids = 77
	binPath := buildProbe(t, syscallProbeSource)
	limits.RootDir = t.TempDir()
	if err := os.Chmod(limits.RootDir, 0o755); err != nil {
		t.Fatal(err)
	}
	runner, err := LoadSubprocessWithLimits(binPath, limits)
	if err != nil {
		t.Fatalf("avvio: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	out, err := runner.Execute(ctx, plugincontract.Input{})
	if err != nil {
		t.Fatalf("esecuzione: %v", err)
	}
	cg := out.Data["cgroup"].(string)
	name := filepath.Base(strings.TrimPrefix(cg, "0::"))
	if !strings.HasPrefix(name, "plugin-") {
		t.Fatalf("il plugin è nel cgroup %q, atteso plugin-*", cg)
	}
	dir := filepath.Join(parent, name)
	if v, err := os.ReadFile(filepath.Join(dir, "pids.max")); err != nil || strings.TrimSpace(string(v)) != "77" {
		t.Errorf("pids.max=%q err=%v, atteso 77", v, err)
	}
	runner.Close()
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Errorf("il cgroup %s esiste ancora dopo la chiusura (err=%v)", dir, err)
	}
}
