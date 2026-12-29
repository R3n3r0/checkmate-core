package main

// Tetti all'uscita dei comandi.
const (
	maxUscitaPacchetti = 32 << 20
	maxUscita          = 1 << 20
	maxEsempi          = 50
)

// Comandi fissi. Nessuno scrive sul sistema: interrogano i gestori di
// pacchetti (dpkg-query, rpm -q, il database di apk), simulano
// l'aggiornamento senza applicarlo (apt-get -s, dnf/yum -C check-update,
// zypper --no-refresh patch-check) o leggono file.
const (
	cmdOSRelease    = "cat /etc/os-release"
	cmdOSReleaseAlt = "cat /usr/lib/os-release"
	cmdUname        = "uname -snrm"
	cmdDpkg         = `dpkg-query -W -f='${Package}\t${Version}\t${source:Package}\t${source:Version}\t${Architecture}\t${db:Status-Abbrev}\n'`
	cmdRpm          = `rpm -qa --qf '%{NAME}\t%{EPOCH}\t%{VERSION}\t%{RELEASE}\t%{ARCH}\t%{SOURCERPM}\n'`
	cmdApk          = "cat /lib/apk/db/installed"
	cmdSS           = "ss -H -tuln"
	cmdApt          = "apt-get -s -o Debug::NoLocking=1 upgrade"
	cmdDnf          = "dnf -q -C --security check-update"
	cmdYum          = "yum -q -C --security check-update"
	cmdZypper       = "zypper --non-interactive --no-refresh patch-check"
	cmdRiavvioDeb   = "test -e /var/run/reboot-required"
	cmdRiavvioRHEL  = "needs-restarting -r"
	cmdRiavvioSUSE  = "zypper --non-interactive --no-refresh needs-rebooting"
	cmdSSHD         = "sudo -n sshd -T"
)

// fileProcNet sono le tabelle dei socket del kernel, il ripiego senza ss.
var fileProcNet = []struct{ file, proto string }{
	{"/proc/net/tcp", "tcp"}, {"/proc/net/tcp6", "tcp"}, {"/proc/net/udp", "udp"}, {"/proc/net/udp6", "udp"},
}

// statoNonTrovato e' l'exit status della shell per un comando inesistente.
const statoNonTrovato = 127

// Sistema e' la release letta da os-release e uname.
type Sistema struct {
	ID       string
	Simili   []string
	Versione string
	Nome     string
	Testo    string
	Kernel   string
	Hostname string
	Arch     string
	// LTS: os-release dichiara una release LTS (Ubuntu).
	LTS bool
}

// Pacchetto e' un pacchetto installato.
type Pacchetto struct {
	Nome             string
	Versione         string
	Sorgente         string
	VersioneSorgente string
	Arch             string
}

// Socket e' un socket in ascolto.
type Socket struct {
	Proto     string
	Indirizzo string
	Porta     int
	Locale    bool
}

// Aggiornamenti sono quelli in attesa secondo il gestore di pacchetti.
type Aggiornamenti struct {
	Strumento string
	Totale    int
	Sicurezza int
	Esempi    []string
}

// Inventario e' cio' che i comandi hanno visto. Per ogni controllo c'e' il
// dato, l'errore (esito incerto) o il motivo per cui non si applica.
type Inventario struct {
	Sistema       *Sistema
	ErroreSistema string

	Gestore           string
	Ecosistema        string
	Pacchetti         []Pacchetto
	ErrorePacchetti   string
	PacchettiTroncati bool

	Ascolto       []Socket
	FonteAscolto  string
	ErroreAscolto string

	Aggiornamenti       *Aggiornamenti
	ErroreAggiornamenti string
	AggiornamentiNA     string

	Riavvio       *bool
	ErroreRiavvio string
	RiavvioNA     string

	SSHD       map[string]string
	ErroreSSHD string

	EOL *EsitoEOL
	// EOLNA: release non valutabile in modo stabile (prodotto sconosciuto).
	EOLNA     string
	ErroreEOL string

	Avvisi []string
}
