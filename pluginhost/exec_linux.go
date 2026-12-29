//go:build linux

package pluginhost

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"syscall"
)

// Questo file contiene il "trampolino" che permette di montare /proc dentro il
// rootfs di un plugin.
//
// Il problema: fra clone(2) e execve(2) servirebbe un momento per montare
// /proc nel nuovo mount namespace, ma os/exec non espone alcun aggancio in
// quell'istante, e SysProcAttr.Chroot fa il chroot direttamente prima della
// exec. Senza /proc dentro il rootfs restano fuori uso /proc/self/exe,
// /proc/net/*, /proc/self/fd e la lettura dei parametri del kernel.
//
// La soluzione classica: invece di eseguire subito il plugin, si esegue una
// copia dell'host stesso con dei marcatori nell'ambiente. All'avvio quella
// copia si riconosce come trampolino, monta /proc nel rootfs, fa il chroot e
// solo allora sostituisce la propria immagine con quella del plugin. Gli stream
// standard attraversano la exec, quindi il protocollo stdio non se ne accorge.
//
// Il trampolino è anche il punto in cui il plugin smette di essere root: dopo
// il chroot passa a Limits.UID/GID e attiva no_new_privs, così nemmeno un
// binario setuid nel rootfs può ridargli i privilegi. Per questo con un rootfs
// si passa sempre di qui, anche quando /proc non va montato.
//
// Ed è dove si installa il filtro seccomp (seccomp_linux.go) e si impostano i
// limiti di risorse: prima della exec, quindi il plugin li trova già attivi
// alla prima istruzione, e i limiti prima di lasciare i privilegi, quindi non
// può rialzarli.

const (
	trampolineEnv     = "GOVA_PLUGIN_TRAMPOLINE"
	trampolineRootEnv = "GOVA_PLUGIN_ROOT"
	trampolineExecEnv = "GOVA_PLUGIN_EXEC"
	trampolineProcEnv = "GOVA_PLUGIN_PROC"
	trampolineUIDEnv  = "GOVA_PLUGIN_UID"
	trampolineGIDEnv  = "GOVA_PLUGIN_GID"
	trampolineRlimEnv = "GOVA_PLUGIN_RLIMITS"
	trampolineSeccEnv = "GOVA_PLUGIN_SECCOMP"
	trampolineCapsEnv = "GOVA_PLUGIN_CAPS"
)

var trampolineVars = []string{trampolineEnv, trampolineRootEnv, trampolineExecEnv, trampolineProcEnv, trampolineUIDEnv, trampolineGIDEnv, trampolineRlimEnv, trampolineSeccEnv, trampolineCapsEnv, netnsModeEnv, netnsFdEnv}

// init intercetta l'avvio quando il processo è stato lanciato come trampolino.
// Sta in init e non in main perché il trampolino deve funzionare per qualunque
// eseguibile che includa questo package — l'applicazione e i binari di test.
func init() {
	if os.Getenv(trampolineEnv) != "1" {
		return
	}
	// Tutto il trampolino gira su un solo thread: il segnale di morte del
	// padre (PR_SET_PDEATHSIG) è un attributo del thread, e deve essere lo
	// stesso thread a impostarlo e a fare la exec del plugin.
	runtime.LockOSThread()
	runTrampoline() // non ritorna: o fa exec del plugin o termina
}

// runTrampoline monta /proc dentro il rootfs, entra in chroot, lascia i
// privilegi ed esegue il plugin. Ogni errore è fatale: proseguire
// significherebbe eseguire il plugin senza l'isolamento previsto.
func runTrampoline() {
	root := os.Getenv(trampolineRootEnv)
	target := os.Getenv(trampolineExecEnv)

	fail := func(format string, a ...any) {
		fmt.Fprintf(os.Stderr, "trampolino plugin: "+format+"\n", a...)
		os.Exit(126)
	}
	if root == "" || target == "" {
		fail("invocato senza rootfs o eseguibile")
	}

	// Con un netns dedicato (netns_linux.go) il trampolino è già nato nel nuovo
	// network namespace (CLONE_NEWNET): aspetta che l'host lo configuri (lo up,
	// forwarder DNS) prima di proseguire. Un annullamento dell'host è fatale.
	if fd := os.Getenv(netnsFdEnv); fd != "" {
		if err := attendiNetns(fd); err != nil {
			fail("%v", err)
		}
	}

	// I limiti di risorse vanno impostati finché si è root: dopo il cambio di
	// uid si potrebbero solo abbassare, e il plugin li erediterà alla exec.
	if err := setRlimitsFromEnv(os.Getenv(trampolineRlimEnv)); err != nil {
		fail("%v", err)
	}

	// La propagazione dei mount va resa privata prima di montare qualsiasi cosa:
	// altrimenti il /proc montato qui potrebbe risalire al mount namespace
	// dell'host, che è esattamente ciò che non deve succedere.
	if err := syscall.Mount("", "/", "", syscall.MS_REC|syscall.MS_PRIVATE, ""); err != nil {
		fail("non riesco a rendere privata la propagazione dei mount: %v", err)
	}

	if os.Getenv(trampolineProcEnv) == "1" {
		procDir := filepath.Join(root, "proc")
		if err := os.MkdirAll(procDir, 0o555); err != nil {
			fail("creazione di %s: %v", procDir, err)
		}
		// nosuid/nodev/noexec: da /proc non deve poter arrivare nulla di
		// eseguibile o privilegiato. Non serve hidepid: grazie al PID namespace
		// il plugin vede comunque solo i propri processi.
		flags := uintptr(syscall.MS_NOSUID | syscall.MS_NODEV | syscall.MS_NOEXEC)
		if err := syscall.Mount("proc", procDir, "proc", flags, ""); err != nil {
			fail("mount di /proc in %s: %v", procDir, err)
		}
	}

	if err := syscall.Chroot(root); err != nil {
		fail("chroot su %s: %v", root, err)
	}
	if err := syscall.Chdir("/"); err != nil {
		fail("chdir dopo il chroot: %v", err)
	}

	uid, errU := strconv.Atoi(os.Getenv(trampolineUIDEnv))
	gid, errG := strconv.Atoi(os.Getenv(trampolineGIDEnv))
	if errU != nil || errG != nil {
		fail("uid/gid del plugin mancanti")
	}
	// Capability concesse al plugin (capability.go): il bounding set si
	// restringe finché si è root, poi dropPrivileges le tiene attraverso il
	// cambio di uid. Un elenco illeggibile, o con una capability non
	// concedibile, ferma il plugin.
	caps, err := decodeCaps(os.Getenv(trampolineCapsEnv))
	if err != nil {
		fail("%v", err)
	}
	if err := restringiBounding(caps, uid); err != nil {
		fail("%v", err)
	}
	if err := dropPrivileges(uid, gid, caps); err != nil {
		fail("%v", err)
	}
	// Il cambio di credenziali azzera il segnale di morte del padre impostato
	// da SysProcAttr.Pdeathsig: va reimpostato, altrimenti un host terminato
	// lascerebbe il plugin orfano. Se l'host è morto proprio in questa
	// finestra il plugin parte comunque, ma senza nessuno all'altro capo di
	// stdin: serve.Serve vede EOF e termina.
	if err := setParentDeathSignal(); err != nil {
		fail("%v", err)
	}
	// Ultimo passo prima della exec: da qui in poi niente mount, chroot o
	// namespace nuovi, nemmeno per un plugin che resta root.
	if os.Getenv(trampolineSeccEnv) == "1" {
		if err := installSeccomp(); err != nil {
			fail("%v", err)
		}
	}

	// Il plugin non deve vedere i marcatori del trampolino.
	if err := syscall.Exec(target, []string{target}, cleanEnv(os.Environ())); err != nil {
		fail("exec di %s: %v", target, err)
	}
}
