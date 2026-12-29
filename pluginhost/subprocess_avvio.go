package pluginhost

import (
	"bufio"
	"fmt"
	"go-va-continous-scanner/logger"
	"go-va-continous-scanner/plugincontract"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
)

// MissingRequirementsError segnala che il rootfs del plugin non contiene i
// comandi di sistema che il suo manifest dichiara di richiedere.
type MissingRequirementsError struct {
	Plugin  string
	RootDir string
	Missing []string
}

func (e *MissingRequirementsError) Error() string {
	where := e.RootDir
	if where == "" {
		where = "(nessun rootfs configurato per questo plugin)"
	}
	return fmt.Sprintf("il plugin %q richiede %s, non presenti nel suo rootfs %s; "+
		"prepara il rootfs con quei comandi invece di installarli sull'host",
		e.Plugin, strings.Join(e.Missing, ", "), where)
}

// pluginProc è una singola istanza in esecuzione del plugin. Il runner ne
// crea una nuova a ogni riavvio.
type pluginProc struct {
	path   string
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	outF   io.Closer // lato host della pipe di stdout
	stdout *bufio.Reader

	done       chan struct{} // chiuso quando il processo è stato raccolto
	state      *os.ProcessState
	waitErr    error
	stderrDone chan struct{}
	errF       io.Closer
	killOnce   sync.Once
	// netScope è Handshake.NetScope.
	netScope bool
	// netns sono le risorse host-side del network namespace dell'esecuzione
	// (netns_linux.go), nil senza netns. Il teardown è agganciato a kill, come
	// per il cgroup.
	netns *netnsHandle
}

// startPlugin avvia il plugin, verifica l'handshake e ne legge il manifest.
// È usato sia al caricamento sia a ogni riavvio, così un processo riavviato
// passa dagli stessi controlli del primo.
//
// Se la preparazione del network namespace (netns_linux.go) fallisce e la
// modalità lo consentiva, ripiega una volta sul comportamento attuale
// (NetnsOff) con un log, invece di lasciare il plugin senza esecuzione: il
// confinamento di rete via netns è una robustezza aggiuntiva dietro il flag
// PLUGIN_NETNS, non un prerequisito per far girare il plugin.
func startPlugin(path string, limits Limits) (*pluginProc, plugincontract.Manifest, error) {
	p, m, err := startPluginNetns(path, limits)
	if err != nil && limits.NetnsMode != NetnsOff && èErroreNetns(err) {
		logger.LogInfo(fmt.Sprintf("plugin %s: preparazione del netns fallita (%v): ripiego sul comportamento attuale senza netns", path, sanitizeLog(err.Error())))
		lim := limits
		lim.NetnsMode = NetnsOff
		return startPluginNetns(path, lim)
	}
	return p, m, err
}

// startPluginNetns è il corpo di startPlugin per una singola modalità di netns
// (quella in limits.NetnsMode): a NetnsOff è il percorso di avvio di sempre,
// invariato.
func startPluginNetns(path string, limits Limits) (*pluginProc, plugincontract.Manifest, error) {
	var none plugincontract.Manifest

	cmd, err := buildPluginCmd(path, limits)
	if err != nil {
		return nil, none, err
	}
	cg, err := attachCgroup(cmd, limits)
	if err != nil {
		return nil, none, err
	}
	// Da qui ogni uscita senza processo avviato deve togliere il cgroup.
	started := false
	defer func() {
		if !started {
			cg.remove()
		}
	}()
	// Netns per esecuzione (no-op a NetnsOff e fuori da Linux): aggiunge
	// CLONE_NEWNET ai cloneflags e la pipe di sincronizzazione, prima della
	// Start. Finché l'handle non passa al pluginProc va liberato in ogni uscita.
	nh, err := predisponiNetns(cmd, limits)
	if err != nil {
		return nil, none, err
	}
	netnsCeduto := false
	defer func() {
		if !netnsCeduto && nh != nil {
			nh.abort()
			nh.teardown()
		}
	}()
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, none, fmt.Errorf("stdin pipe per %q: %w", path, err)
	}
	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		return nil, none, fmt.Errorf("stdout pipe per %q: %w", path, err)
	}
	stderrPipe, err := cmd.StderrPipe()
	if err != nil {
		return nil, none, fmt.Errorf("stderr pipe per %q: %w", path, err)
	}

	if err := cmd.Start(); err != nil {
		if limits.RootDir != "" {
			// Chroot e namespace richiedono privilegi: se mancano è meglio
			// fallire che eseguire il plugin senza l'isolamento promesso.
			return nil, none, fmt.Errorf("avvio subprocess isolato %q (rootfs %q): %w — "+
				"chroot e namespace richiedono privilegi (root o CAP_SYS_ADMIN)", path, limits.RootDir, err)
		}
		return nil, none, fmt.Errorf("avvio subprocess %q: %w", path, err)
	}
	started = true
	cg.started()
	// Il capo di lettura della pipe di sincronizzazione ora lo tiene il figlio:
	// l'host chiude la propria copia.
	if nh != nil {
		nh.chiudiLatoFiglio()
	}

	// Con un rootfs i limiti li ha già impostati il trampolino, prima della
	// exec; altrimenti si applicano ora al processo appena avviato (no-op
	// fuori da Linux).
	if !rlimitsBeforeExec(limits) {
		applyRlimits(cmd.Process.Pid, limits)
	}

	p := &pluginProc{
		path:       path,
		cmd:        cmd,
		stdin:      stdin,
		outF:       stdoutPipe,
		stdout:     bufio.NewReaderSize(stdoutPipe, 64*1024),
		done:       make(chan struct{}),
		stderrDone: make(chan struct{}),
		errF:       stderrPipe,
		netns:      nh,
	}
	// Da qui il teardown del netns è responsabilità di p.kill: l'handle è
	// "ceduto" e il defer di sopra non deve più liberarlo.
	netnsCeduto = true

	// Il processo si raccoglie con Process.Wait e non con Cmd.Wait: quest'ultima
	// chiuderebbe le pipe appena il processo esce, anche mentre se ne stanno
	// ancora leggendo gli ultimi byte. Le pipe le chiude kill.
	go func() {
		p.state, p.waitErr = cmd.Process.Wait()
		cg.remove()
		close(p.done)
	}()

	// Inoltra lo stderr del plugin ai log dell'host (i plugin loggano su stderr,
	// stdout è riservato al protocollo).
	go func() {
		forwardStderr(path, stderrPipe)
		close(p.stderrDone)
	}()

	// Configurazione host-side del netns (lo up, forwarder DNS) e sblocco del
	// trampolino, ora che il processo è avviato e p.kill è pronto a raccoglierlo.
	// Il trampolino è bloccato in attesa: un errore qui va segnalato prima che
	// resti appeso. L'errore è un errNetnsSetup, così startPlugin può ripiegare.
	if nh != nil {
		if err := nh.configura(cmd.Process.Pid); err != nil {
			p.kill()
			return nil, none, err
		}
	}

	m, err := p.handshake(limits)
	if err != nil {
		p.kill()
		return nil, none, err
	}
	return p, m, nil
}
