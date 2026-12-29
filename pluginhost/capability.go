package pluginhost

// Capability Linux per singolo plugin.
//
// Un plugin nel rootfs gira come nobody, senza capability: è giusto per quasi
// tutti, ma un plugin che deve aprire un socket raw (CAP_NET_RAW) o ascoltare
// su una porta sotto la 1024 (CAP_NET_BIND_SERVICE, es. 137 per NBNS) finora
// aveva solo PLUGIN_UID=0, che rende root TUTTI i plugin del server con TUTTE
// le capability. Ora la capability si concede al plugin che la chiede, e solo
// a lui:
//
//   - il plugin la DICHIARA nel manifest (Manifest.Capabilities). Dichiarare
//     non dà nulla: è una richiesta;
//   - l'amministratore la CONCEDE al plugin installato (services/plugins,
//     PUT /api/plugins/:id/capabilities), legata al checksum del binario: un
//     binario nuovo riparte senza capability;
//   - l'host la APPLICA (Limits.Capabilities) solo se è in questo elenco di
//     capability concedibili, solo a un plugin nel suo rootfs, e solo se il
//     manifest la dichiara. Nel trampolino (exec_linux.go) il bounding set
//     perde tutte le altre, il plugin passa a PLUGIN_UID con le concesse in
//     permitted, effective e ambient, e da lì no_new_privs e seccomp come
//     sempre: le capability attraversano la exec del plugin senza file
//     capability né setuid.
//
// Le capability concedibili sono poche di proposito: quelle di rete che
// servono a una scansione. CAP_NET_ADMIN, CAP_SYS_ADMIN, CAP_SYS_PTRACE e le
// altre danno un'uscita dal sandbox e non si concedono a nessun plugin.

import (
	"fmt"
	"sort"
	"strings"

	"go-va-continous-scanner/plugincontract"
)

// capabilitaConcedibili sono le capability che un plugin può ricevere, con
// il loro numero Linux (include/uapi/linux/capability.h).
var capabilitaConcedibili = map[string]uint{
	"CAP_NET_BIND_SERVICE": 10,
	"CAP_NET_RAW":          13,
}

// maxCapabilities limita quante capability un manifest può dichiarare.
const maxCapabilities = 8

// CapabilitaConcedibili elenca, in ordine, le capability che un plugin può
// ricevere.
func CapabilitaConcedibili() []string {
	out := make([]string, 0, len(capabilitaConcedibili))
	for c := range capabilitaConcedibili {
		out = append(out, c)
	}
	sort.Strings(out)
	return out
}

// CapabilityError è una capability fuori dall'elenco delle concedibili, o
// concessa senza che il manifest la dichiari.
type CapabilityError struct{ Motivo string }

func (e *CapabilityError) Error() string { return e.Motivo }

// NormalizzaCapabilities porta un elenco di capability alla forma canonica
// (CAP_ maiuscolo, senza doppioni, in ordine) e rifiuta quelle che non si
// concedono. "net_raw" e "CAP_NET_RAW" sono la stessa.
func NormalizzaCapabilities(in []string) ([]string, error) {
	if len(in) > maxCapabilities {
		return nil, &CapabilityError{fmt.Sprintf("al massimo %d capability", maxCapabilities)}
	}
	visti := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, c := range in {
		n := strings.ToUpper(strings.TrimSpace(c))
		if n != "" && !strings.HasPrefix(n, "CAP_") {
			n = "CAP_" + n
		}
		if _, ok := capabilitaConcedibili[n]; !ok {
			return nil, &CapabilityError{fmt.Sprintf("capability %q non concedibile a un plugin: sono ammesse solo %s",
				truncateUTF8(c, 40), strings.Join(CapabilitaConcedibili(), ", "))}
		}
		if !visti[n] {
			visti[n] = true
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return out, nil
}

// numeriCapability traduce capability già normalizzate nei numeri Linux.
func numeriCapability(nomi []string) ([]uint, error) {
	out := make([]uint, 0, len(nomi))
	for _, n := range nomi {
		v, ok := capabilitaConcedibili[n]
		if !ok {
			return nil, &CapabilityError{fmt.Sprintf("capability %q non concedibile", n)}
		}
		out = append(out, v)
	}
	return out, nil
}

// concedibileNumero dice se il numero è quello di una capability concedibile:
// il trampolino ricontrolla ciò che riceve dall'ambiente.
func concedibileNumero(v uint) bool {
	for _, n := range capabilitaConcedibili {
		if n == v {
			return true
		}
	}
	return false
}

// verificaCapabilities controlla, prima di avviare il plugin, che le
// capability concesse si possano applicare: tutte concedibili, e il plugin
// nel suo rootfs. Senza rootfs non c'è il trampolino che lascia root
// tenendo solo quelle: il plugin girerebbe con l'utente dell'host.
func verificaCapabilities(limits Limits) error {
	if len(limits.Capabilities) == 0 {
		return nil
	}
	if _, err := NormalizzaCapabilities(limits.Capabilities); err != nil {
		return err
	}
	if limits.RootDir == "" {
		return &CapabilityError{"le capability si concedono solo a un plugin che gira nel suo rootfs"}
	}
	return nil
}

// capabilitiesDichiarate controlla, dopo l'handshake, che il manifest
// dichiari ogni capability concessa: una concessione per un binario che non
// la chiede (binario sostituito, concessione sbagliata) ferma il plugin.
func capabilitiesDichiarate(limits Limits, m plugincontract.Manifest) error {
	if len(limits.Capabilities) == 0 {
		return nil
	}
	dichiarate, err := NormalizzaCapabilities(m.Capabilities)
	if err != nil {
		return err
	}
	for _, c := range limits.Capabilities {
		n, _ := NormalizzaCapabilities([]string{c})
		if len(n) == 1 && !contiene(dichiarate, n[0]) {
			return &CapabilityError{fmt.Sprintf("il plugin %q non dichiara %s nel manifest, ma gli è stata concessa: concessione rifiutata", m.Name, n[0])}
		}
	}
	return nil
}

func contiene(xs []string, x string) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}
