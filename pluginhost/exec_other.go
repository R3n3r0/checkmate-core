//go:build !linux

package pluginhost

import (
	"fmt"
	"os/exec"
	"runtime"
)

// rlimitsBeforeExec è sempre falso fuori da Linux: non c'è trampolino, e i
// limiti di risorse non sono comunque applicati.
func rlimitsBeforeExec(Limits) bool { return false }

// buildPluginCmd prepara il comando con cui avviare il plugin. Fuori da Linux
// non esistono i namespace né il montaggio di /proc: resta il chroot sul rootfs
// del plugin, dove disponibile, più l'isolamento di process group. Su Windows
// non c'è nemmeno il chroot: un plugin con rootfs viene rifiutato invece di
// girare senza l'isolamento promesso. Non c'è nemmeno Pdeathsig, che è solo
// Linux: un plugin rimasto orfano termina comunque alla chiusura di stdin.
func buildPluginCmd(binaryPath string, limits Limits) (*exec.Cmd, error) {
	// Le capability per plugin esistono solo su Linux: altrove un plugin che
	// le ha ricevute non parte, invece di girare senza ciò che si aspetta.
	if len(limits.Capabilities) > 0 {
		return nil, &CapabilityError{"le capability per plugin sono applicate solo su Linux"}
	}
	execPath := binaryPath
	if limits.RootDir != "" {
		if runtime.GOOS == "windows" {
			return nil, fmt.Errorf("rootfs %q non supportato su windows", limits.RootDir)
		}
		inner, err := prepareRootfs(limits.RootDir, binaryPath)
		if err != nil {
			return nil, err
		}
		execPath = inner
	}
	cmd := exec.Command(execPath)
	cmd.Env = pluginEnv()
	cmd.SysProcAttr = sandboxSysProcAttr(limits)
	return cmd, nil
}
