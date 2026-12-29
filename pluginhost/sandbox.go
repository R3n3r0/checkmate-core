package pluginhost

import (
	"os"
	"strconv"
	"strings"
	"time"
)

// Limits definisce i vincoli applicati a un plugin eseguito come subprocess.
// Sono la base del contenimento per i plugin non fidati installati a runtime.
type Limits struct {
	// MemoryMB limita la memoria (heap, RLIMIT_DATA). 0 = nessun limite.
	// Applicato solo su Linux (rlimit); altrove è un no-op.
	MemoryMB int
	// CPUSeconds limita il tempo CPU cumulativo del processo. 0 = nessun
	// limite. Solo Linux. Il conteggio vale per la vita del processo, non per
	// la singola chiamata: un plugin persistente che lo esaurisce viene ucciso
	// dal kernel e il runner lo riavvia alla chiamata successiva, con un
	// budget nuovo. Resta quindi una guardia per processo contro i loop di CPU.
	CPUSeconds int
	// MaxOpenFiles limita i descrittori aperti (RLIMIT_NOFILE). 0 = nessun
	// limite. Solo Linux.
	MaxOpenFiles int
	// MaxFileSizeMB limita la dimensione dei file che il plugin può scrivere
	// (RLIMIT_FSIZE): oltre, il kernel lo termina con SIGXFSZ. 0 = nessun
	// limite. Solo Linux.
	//
	// RLIMIT_NPROC invece non si imposta: conta i processi per uid, non per
	// processo. Tutti i plugin nel rootfs girano come nobody e quelli senza
	// rootfs con l'uid dell'host, e i thread del runtime Go contano anch'essi:
	// un valore stretto farebbe fallire plugin innocenti (o l'host stesso),
	// uno largo non proteggerebbe da nulla. Il tetto giusto è MaxPids.
	MaxFileSizeMB int
	// MaxPids limita processi e thread del plugin (pids.max del cgroup v2
	// dedicato): ferma una fork bomb senza toccare gli altri plugin. Ha
	// effetto solo con CgroupParent. 0 = nessun limite.
	MaxPids int
	// CgroupParent è una directory cgroup v2 delegata allo scanner (es.
	// /sys/fs/cgroup/checkmate/plugins), vuota di processi: per ogni avvio del
	// plugin vi si crea un cgroup figlio in cui il processo nasce già
	// (CLONE_INTO_CGROUP), rimosso quando il plugin termina. Vuota = nessun
	// cgroup. Solo Linux.
	CgroupParent string
	// Seccomp installa, con un rootfs, il filtro che nega al plugin le
	// syscall di mount, namespace, ptrace, moduli del kernel, bpf e io_uring.
	// Solo Linux amd64 e arm64.
	Seccomp bool
	// MaxMessageBytes limita la dimensione di un singolo messaggio (una riga)
	// che il plugin manda all'host. Un plugin che lo supera viene ucciso: senza
	// tetto, gigabyte scritti senza andare a capo finirebbero tutti nella
	// memoria dell'host. 0 = DefaultMaxMessageBytes; non esiste "nessun limite".
	MaxMessageBytes int
	// StartupTimeout limita l'attesa dell'handshake all'avvio del plugin.
	StartupTimeout time.Duration
	// RootDir è il rootfs dedicato al plugin: la directory che contiene le sue
	// dipendenze di sistema. Se valorizzata, il plugin viene eseguito in chroot
	// su di essa e in namespace propri (mount/PID/IPC/UTS), quindi non vede il
	// filesystem né i processi dell'host. Vuota = nessun rootfs, il plugin gira
	// come semplice subprocess (comportamento storico).
	//
	// Le dipendenze vivono QUI e non in / dell'host: è ciò che permette a un
	// plugin di avere i propri binari di sistema senza che l'host venga
	// modificato per accontentarlo.
	RootDir string
	// MountProc monta /proc dentro il rootfs del plugin. Senza, restano fuori
	// uso /proc/self/exe, /proc/net/*, /proc/self/fd e i parametri del kernel:
	// gli strumenti che li leggono non funzionano. Ha effetto solo su Linux e
	// solo insieme a RootDir.
	MountProc bool
	// UID e GID sono l'utente con cui il plugin gira dentro il rootfs. Per fare
	// il chroot l'host deve essere root, e senza questo passaggio il plugin
	// erediterebbe uid 0 con tutte le capability: da lì uscire dal chroot è
	// banale (core_pattern, doppio chroot, mknod). 0 = resta root, da usare
	// solo per strumenti che ne hanno davvero bisogno (es. nmap -O).
	UID int
	GID int
	// Capabilities sono le capability Linux concesse al plugin (es.
	// CAP_NET_RAW), oltre a UID/GID: il plugin le ha in effective, permitted
	// e ambient, il bounding set perde tutte le altre. Solo quelle in
	// CapabilitaConcedibili, solo con un RootDir, solo su Linux, e solo se il
	// manifest le dichiara (vedi capability.go). Vuota = nessuna capability,
	// il caso normale.
	Capabilities []string
	// NetnsMode è la modalità del network namespace dedicato all'esecuzione
	// (netns.go). Lo zero-value è NetnsOff: nessun netns, comportamento
	// identico a oggi. Ha effetto solo su Linux, solo con un RootDir e solo
	// dietro il flag PLUGIN_NETNS (NetnsGlobaleAttivo); altrove è ignorata. La
	// risolve il chiamante con RisolviNetnsMode dopo aver letto il manifest:
	// DefaultLimits non la imposta (resta NetnsOff).
	NetnsMode NetnsMode
}

// envNetns è il flag globale che abilita il netns per esecuzione (netns.go).
// DEFAULT OFF: solo 1/true/on/yes lo accendono, l'assenza vale spento. A flag
// spento il comportamento è identico a oggi.
const envNetns = "PLUGIN_NETNS"

// NetnsGlobaleAttivo dice se l'operatore ha acceso il netns per esecuzione.
// Semantica opposta a proxyNetguardAttivo (netproxy.go), che è acceso di
// default: qui il default è SPENTO.
func NetnsGlobaleAttivo() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(envNetns))) {
	case "1", "true", "on", "yes":
		return true
	}
	return false
}

// DefaultMaxMessageBytes è il tetto di default per un messaggio del plugin.
// Le risposte più grosse dei plugin reali (elenchi di porte, righe di CSV)
// stanno ampiamente sotto.
const DefaultMaxMessageBytes = 32 << 20

// maxMessageBytes ritorna il tetto effettivo per i messaggi del plugin.
func (l Limits) maxMessageBytes() int {
	if l.MaxMessageBytes > 0 {
		return l.MaxMessageBytes
	}
	return DefaultMaxMessageBytes
}

// nobodyID è l'uid/gid di nobody, il default per i plugin nel rootfs.
const nobodyID = 65534

// envID legge un intero non negativo dall'ambiente (uid, gid, limiti), con
// def se assente o non valido.
func envID(name string, def int) int {
	if v, err := strconv.Atoi(os.Getenv(name)); err == nil && v >= 0 {
		return v
	}
	return def
}

// rootfsPluginPath è il percorso, visto da dentro il rootfs, in cui viene
// collocato il binario del plugin. Deve essere raggiungibile dopo il chroot:
// il kernel risolve il percorso dell'eseguibile nel nuovo root.
const rootfsPluginPath = "/plugin.bin"

// Limiti di memoria, CPU e dimensione dei file di default. Bastano ai plugin
// Go; uno strumento esterno può chiedere di più: nuclei carica il catalogo dei
// template e con 512 MiB muore con "out of memory" prima di partire, il
// database di trivy supera 1 GiB e la sua scrittura fallisce con "file too
// large" (l'immagine Docker li alza).
const (
	defaultMemoryMB   = 512
	defaultCPUSeconds = 60
	defaultFileSizeMB = 1024
)

// DefaultLimits sono i limiti applicati quando non specificati diversamente.
// PLUGIN_MEMORY_MB, PLUGIN_CPU_SECONDS e PLUGIN_FILE_SIZE_MB li cambiano per
// tutti i plugin (0 = nessun limite): valgono anche per i comandi che il
// plugin avvia, che ereditano i rlimit.
func DefaultLimits() Limits {
	return Limits{
		MemoryMB:        envID("PLUGIN_MEMORY_MB", defaultMemoryMB),
		CPUSeconds:      envID("PLUGIN_CPU_SECONDS", defaultCPUSeconds),
		MaxOpenFiles:    4096,
		MaxFileSizeMB:   envID("PLUGIN_FILE_SIZE_MB", defaultFileSizeMB),
		MaxMessageBytes: DefaultMaxMessageBytes,
		StartupTimeout:  10 * time.Second,
		// Quando c'è un rootfs, /proc serve: molti strumenti di sistema non
		// funzionano senza. Disattivabile per chi vuole il rootfs più spoglio
		// possibile.
		MountProc: true,
		UID:       envID("PLUGIN_UID", nobodyID),
		GID:       envID("PLUGIN_GID", nobodyID),
		// Un plugin Go ha una decina di thread, nmap qualcuno in più: 256
		// lascia ampio margine e ferma comunque una fork bomb.
		MaxPids:      envID("PLUGIN_MAX_PIDS", 256),
		CgroupParent: os.Getenv("PLUGIN_CGROUP_PARENT"),
		Seccomp:      os.Getenv("PLUGIN_SECCOMP") != "0",
	}
}
