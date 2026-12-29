//go:build linux

package pluginhost

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"

	"go-va-continous-scanner/plugins/netguard"
)

// Lato HOST del network namespace per esecuzione (docs/DESIGN-SANDBOX-RETE.md,
// ramo c). Tutte le operazioni privilegiate di rete le fa l'host, che ha
// CAP_SYS_ADMIN (setns) e — col flag PLUGIN_NETNS — CAP_NET_ADMIN (lo up): mai
// il plugin, al quale il seccomp (seccomp_linux.go) continua a negare
// unshare/setns/clone(NEWNET). Il netns nasce al clone del trampolino
// (CLONE_NEWNET, vedi predisponiNetns), è anonimo e legato al processo: sparisce
// da solo quando il figlio muore (auto-GC, niente leak su crash).
//
// Sincronizzazione host↔trampolino: una pipe il cui capo di lettura passa al
// figlio via ExtraFiles. Il trampolino, appena nato nel nuovo netns, si blocca
// in lettura (attendiNetns) finché l'host non ha portato su lo e avviato il
// forwarder DNS e scrive il "via libera" ('G'); se l'host annulla, chiude la
// pipe senza scrivere e il trampolino esce non-zero (il runner ripiega su
// NetnsOff).
//
// MODALITÀ IMPLEMENTATE QUI:
//
//   - NetnsProxy (plugin non-raw): netns loopback-only, l'unica uscita è il
//     proxy netguard in ascolto nel netns (apriListener).
//   - NetnsAmbito (scanner raw: nmap-scan, lan-discovery, hello-scan,
//     nuclei-scan): netns con una coppia veth verso il netns del container
//     (NAT/masquerade lato container) e regole nft che consentono SOLO gli
//     IP/reti degli ambiti autorizzati del team (default-deny in uscita). Così
//     SYN/UDP/raw verso i bersagli in ambito sono preservati (il plugin con
//     CAP_NET_RAW li apre da sé), tutto il resto è droppato. Le regole si
//     (ri)applicano per esecuzione (applicaAmbito), perché l'ambito del team
//     arriva con Input.NetScope a ogni Execute, mentre il netns nasce una volta.
//
// La parte privilegiata usa i comandi di sistema `ip`, `nft` e `nsenter`
// (iproute2, nftables, util-linux) eseguiti dall'host, che ha CAP_SYS_ADMIN e
// CAP_NET_ADMIN. Se uno di questi manca, la preparazione fallisce con un
// errNetnsSetup e il runner ripiega sul comportamento attuale (NetnsOff): la
// feature resta dietro il flag PLUGIN_NETNS e degrada in sicurezza. La logica
// pura (traduzione ambito→nft, ruleset, parsing DNS) sta in netns.go, testabile
// su macOS; qui c'è solo l'applicazione reale, verificabile solo in Linux/Docker.
//
// DNS: il forwarder ascolta su 127.0.0.1:53 dentro il netns (coperto da nft
// "oif lo accept") e inoltra al resolver del container dal netns dell'host. In
// modalità ambito filtra per ambito (risponde solo per i nomi in ambito) e
// aggiunge al set nft l'IP risolto con un timeout breve: così l'IP ammesso è
// esattamente quello consegnato allo strumento (mitigazione DNS-rebinding) e i
// *.dominio diventano raggiungibili senza pre-risoluzione. Perché gli strumenti
// che risolvono da sé usino questo forwarder, il resolv.conf del rootfs deve
// puntare a 127.0.0.1 quando PLUGIN_NETNS è acceso (lo scrive entrypoint.sh).

// Variabili di servizio passate al trampolino (ripulite da cleanEnv).
const (
	netnsModeEnv = "GOVA_PLUGIN_NETNS"    // modalità ("proxy")
	netnsFdEnv   = "GOVA_PLUGIN_NETNS_FD" // fd della pipe di sincronizzazione nel figlio
)

// errNetnsSetup è il sentinella di ogni errore nella preparazione del netns: il
// runner lo riconosce (èErroreNetns) e ripiega sul comportamento attuale.
var errNetnsSetup = errors.New("preparazione del network namespace fallita")

func netnsErr(fase string, err error) error {
	return fmt.Errorf("%w: %s: %v", errNetnsSetup, fase, err)
}

// èErroreNetns indica se err viene dalla preparazione del netns.
func èErroreNetns(err error) bool { return errors.Is(err, errNetnsSetup) }

// netnsHandle sono le risorse host-side di un netns per esecuzione, da liberare
// a fine vita del processo (teardown idempotente).
type netnsHandle struct {
	mode NetnsMode
	pid  int

	// pipe di sincronizzazione: readChild è il capo di lettura ereditato dal
	// figlio (l'host chiude la propria copia dopo la Start), writeHost quello di
	// scrittura con cui l'host dà il via libera o annulla.
	readChild *os.File
	writeHost *os.File

	dns  *dnsForwarder
	once sync.Once

	// Campi della modalità NetnsAmbito (scanner raw). Vuoti in NetnsProxy.
	vethHost string                          // nome del capo veth lato container (<= IFNAMSIZ)
	vethPlug string                          // nome del capo veth spostato nel netns del plugin
	tabella  string                          // tabella nft della catena output nel netns del plugin
	nat      string                          // tabella nft del masquerade lato container
	gw       netip.Addr                      // IP del gateway (capo veth lato container)
	plug     netip.Addr                      // IP del capo veth lato plugin
	sub      netip.Prefix                    // /30 della coppia veth
	ambito   atomic.Pointer[netguard.Ambito] // ambito dell'esecuzione corrente (per il forwarder)
}

// predisponiNetns, prima della Start, aggiunge CLONE_NEWNET ai cloneflags del
// trampolino, crea la pipe di sincronizzazione e la passa al figlio. Ritorna
// (nil, nil) quando non c'è nulla da fare (modalità off, nessun rootfs, o
// modalità ambito non ancora implementata): in quei casi il percorso di avvio
// resta identico a oggi.
func predisponiNetns(cmd *exec.Cmd, limits Limits) (*netnsHandle, error) {
	if limits.NetnsMode == NetnsOff || limits.RootDir == "" {
		return nil, nil
	}
	if limits.NetnsMode != NetnsProxy && limits.NetnsMode != NetnsAmbito {
		return nil, nil
	}
	pr, pw, err := os.Pipe()
	if err != nil {
		return nil, netnsErr("pipe di sincronizzazione", err)
	}
	cmd.ExtraFiles = append(cmd.ExtraFiles, pr)
	// Il primo ExtraFiles diventa fd 3 nel figlio: 2 + len(ExtraFiles).
	childFd := 2 + len(cmd.ExtraFiles)
	cmd.Env = append(cmd.Env,
		netnsModeEnv+"="+limits.NetnsMode.String(),
		netnsFdEnv+"="+strconv.Itoa(childFd),
	)
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.Cloneflags |= syscall.CLONE_NEWNET
	h := &netnsHandle{mode: limits.NetnsMode, readChild: pr, writeHost: pw}
	if limits.NetnsMode == NetnsAmbito {
		// Nomi e sottorete per-esecuzione, così veth, tabelle nft e teardown sono
		// mirati e due netns contemporanei non si pestano i piedi lato container.
		tok := tokenNetns()
		h.vethHost = "ckh_" + tok[:8]
		h.vethPlug = "ckp_" + tok[:8]
		h.tabella = "checkmate_" + tok
		h.nat = "checkmate_nat_" + tok
		h.sub, h.gw, h.plug = allocaSottorete()
	}
	return h, nil
}
