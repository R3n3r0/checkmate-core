//go:build !unix

package pluginhost

import (
	"os/exec"
	"syscall"
)

// sandboxSysProcAttr non applica isolamento di process group su piattaforme non
// unix.
func sandboxSysProcAttr(Limits) *syscall.SysProcAttr { return nil }

// killProcessTree ripiega sulla terminazione del solo processo.
func killProcessTree(cmd *exec.Cmd) {
	if cmd != nil && cmd.Process != nil {
		_ = cmd.Process.Kill()
	}
}

// oNoFollow non esiste fuori da unix; resta O_EXCL, che rifiuta comunque un
// percorso già presente, link compresi. Il rootfs qui è rifiutato a monte.
const oNoFollow = 0
