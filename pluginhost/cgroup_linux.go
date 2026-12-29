//go:build linux

package pluginhost

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"go-va-continous-scanner/helper"
	"go-va-continous-scanner/logger"
	"golang.org/x/sys/unix"
)

// pluginCgroup è il cgroup v2 di una singola istanza del plugin. Il processo ci
// nasce dentro (CLONE_INTO_CGROUP), quindi non c'è un momento in cui gira
// senza il limite; i figli che crea ci restano, e pids.max li conta tutti.
type pluginCgroup struct {
	dir string
	fd  int
}

// attachCgroup crea il cgroup per la prossima Start di cmd e ve la indirizza.
// Senza CgroupParent ritorna nil: nessun cgroup. Se CgroupParent è impostato
// ma il cgroup non si può creare, l'avvio fallisce: l'operatore ha chiesto un
// limite, e far partire il plugin senza vorrebbe dire ignorarlo in silenzio.
func attachCgroup(cmd *exec.Cmd, lim Limits) (*pluginCgroup, error) {
	if lim.CgroupParent == "" {
		return nil, nil
	}
	// Il controller pids va abilitato per i figli del parent. Se è già attivo
	// la scrittura è innocua; se fallisce (parent con processi dentro, o non
	// delegato) se ne accorge la scrittura di pids.max qui sotto.
	_ = os.WriteFile(filepath.Join(lim.CgroupParent, "cgroup.subtree_control"), []byte("+pids"), 0)

	dir := filepath.Join(lim.CgroupParent, "plugin-"+helper.UniqueString(12))
	if err := os.Mkdir(dir, 0o755); err != nil {
		return nil, fmt.Errorf("cgroup del plugin in %s: %w", lim.CgroupParent, err)
	}
	cg := &pluginCgroup{dir: dir, fd: -1}
	if lim.MaxPids > 0 {
		if err := os.WriteFile(filepath.Join(dir, "pids.max"), []byte(strconv.Itoa(lim.MaxPids)), 0); err != nil {
			cg.remove()
			return nil, fmt.Errorf("pids.max nel cgroup %s (il parent deve essere un cgroup v2 delegato e senza processi): %w", dir, err)
		}
	}
	fd, err := unix.Open(dir, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		cg.remove()
		return nil, fmt.Errorf("apertura del cgroup %s: %w", dir, err)
	}
	cg.fd = fd
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.UseCgroupFD = true
	cmd.SysProcAttr.CgroupFD = fd
	return cg, nil
}

// started chiude il descrittore, che serviva solo alla Start.
func (cg *pluginCgroup) started() {
	if cg == nil || cg.fd < 0 {
		return
	}
	_ = unix.Close(cg.fd)
	cg.fd = -1
}

// remove elimina il cgroup. Va chiamata dopo che il plugin è stato raccolto:
// un cgroup si rimuove solo vuoto, e i figli del plugin (nel suo PID
// namespace muoiono con lui) possono metterci un attimo a sparire.
func (cg *pluginCgroup) remove() {
	if cg == nil {
		return
	}
	cg.started()
	var err error
	for i := 0; i < 50; i++ {
		if err = unix.Rmdir(cg.dir); err == nil || errors.Is(err, unix.ENOENT) {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	logger.LogErrorWithLine(err, fmt.Sprintf("rimozione del cgroup %s", cg.dir))
}
