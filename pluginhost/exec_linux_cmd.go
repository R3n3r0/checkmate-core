//go:build linux

package pluginhost

import (
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"syscall"
)

// rlimitsBeforeExec indica se i limiti di risorse vengono impostati prima
// della exec del plugin (dal trampolino) invece che con prlimit dopo la Start.
func rlimitsBeforeExec(limits Limits) bool { return limits.RootDir != "" }

// cleanEnv rimuove le variabili di servizio del trampolino.
func cleanEnv(env []string) []string {
	out := env[:0:0]
	for _, kv := range env {
		name, _, _ := strings.Cut(kv, "=")
		if slices.Contains(trampolineVars, name) {
			continue
		}
		out = append(out, kv)
	}
	return out
}

// buildPluginCmd prepara il comando con cui avviare il plugin, applicando
// l'isolamento previsto dai limiti. In ogni caso il plugin riceve solo
// l'ambiente filtrato da pluginEnv, mai quello completo dell'host.
func buildPluginCmd(binaryPath string, limits Limits) (*exec.Cmd, error) {
	if err := verificaCapabilities(limits); err != nil {
		return nil, err
	}
	caps, err := encodeCaps(limits.Capabilities)
	if err != nil {
		return nil, err
	}

	// Nessun rootfs: solo isolamento di process group.
	if limits.RootDir == "" {
		cmd := exec.Command(binaryPath)
		cmd.Env = pluginEnv()
		attr := sandboxSysProcAttr(Limits{})
		// Se l'host muore, il plugin muore con lui invece di restare orfano.
		attr.Pdeathsig = syscall.SIGKILL
		cmd.SysProcAttr = attr
		return cmd, nil
	}

	// Con un rootfs il binario va copiato al suo interno: dopo il chroot il
	// percorso dell'eseguibile viene risolto nel nuovo root.
	inner, err := prepareRootfs(limits.RootDir, binaryPath)
	if err != nil {
		return nil, err
	}

	self, err := os.Executable()
	if err != nil {
		return nil, fmt.Errorf("percorso dell'eseguibile corrente (serve al trampolino del sandbox): %w", err)
	}

	proc, secc := "0", "0"
	if limits.MountProc {
		proc = "1"
	}
	if limits.Seccomp {
		secc = "1"
	}
	cmd := exec.Command(self)
	cmd.Env = append(pluginEnv(),
		trampolineEnv+"=1",
		trampolineRootEnv+"="+limits.RootDir,
		trampolineExecEnv+"="+inner,
		trampolineProcEnv+"="+proc,
		trampolineUIDEnv+"="+strconv.Itoa(limits.UID),
		trampolineGIDEnv+"="+strconv.Itoa(limits.GID),
		trampolineRlimEnv+"="+encodeRlimits(limits),
		trampolineSeccEnv+"="+secc,
		trampolineCapsEnv+"="+caps,
	)
	// Qui NON si imposta Chroot: lo fa il trampolino, prima di lasciare i
	// privilegi. Pdeathsig copre il trampolino fino al cambio di uid, che lo
	// azzera; da lì in poi lo reimposta il trampolino stesso.
	attr := &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGKILL}
	sandboxCloneflags(attr)
	cmd.SysProcAttr = attr
	return cmd, nil
}
