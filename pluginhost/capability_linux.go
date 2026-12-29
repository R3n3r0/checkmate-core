//go:build linux

package pluginhost

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// L'applicazione delle capability concesse, nel trampolino (exec_linux.go).
// I passi, nell'ordine:
//
//  1. restringiBounding, ancora root: dal bounding set esce ogni capability
//     non concessa, così né il plugin né un suo figlio possono riaverla,
//     nemmeno se il plugin resta root (PLUGIN_UID=0). Serve CAP_SETPCAP:
//     senza, per un plugin non root si salta (vedi la funzione);
//  2. dropPrivileges: PR_SET_KEEPCAPS e il cambio di uid; poi
//     alzaCapabilities riduce permitted, effective e inheritable alle
//     concesse e le mette nell'ambient, l'unico insieme che passa una exec
//     senza file capability. Poi no_new_privs e seccomp, come sempre.
//
// Alla exec il kernel calcola permitted = ambient (il binario del plugin non
// ha file capability, e no_new_privs non toglie l'ambient), effective =
// ambient: il plugin ha le concesse e nient'altro.

// capUltima è il numero più alto che si prova a togliere dal bounding set:
// oltre cap_last_cap del kernel PR_CAPBSET_DROP risponde EINVAL.
const capUltima = 63

// encodeCaps scrive i numeri delle capability per il trampolino: "10,13".
func encodeCaps(nomi []string) (string, error) {
	if len(nomi) == 0 {
		return "", nil
	}
	norm, err := NormalizzaCapabilities(nomi)
	if err != nil {
		return "", err
	}
	numeri, err := numeriCapability(norm)
	if err != nil {
		return "", err
	}
	parti := make([]string, 0, len(numeri))
	for _, n := range numeri {
		parti = append(parti, strconv.FormatUint(uint64(n), 10))
	}
	return strings.Join(parti, ","), nil
}

// decodeCaps legge l'elenco del trampolino. Ricontrolla ogni numero contro
// le concedibili: l'ambiente lo scrive l'host, ma è l'ultima occasione per
// non dare a un plugin ciò che non deve avere.
func decodeCaps(s string) ([]uint, error) {
	if s == "" {
		return nil, nil
	}
	var out []uint
	for _, p := range strings.Split(s, ",") {
		v, err := strconv.ParseUint(p, 10, 8)
		if err != nil || !concedibileNumero(uint(v)) {
			return nil, fmt.Errorf("capability %q non concedibile", p)
		}
		out = append(out, uint(v))
	}
	return out, nil
}

func capIn(caps []uint, c uint) bool {
	for _, v := range caps {
		if v == c {
			return true
		}
	}
	return false
}

// restringiBounding toglie dal bounding set tutte le capability non
// concesse. Serve CAP_SETPCAP: va fatto da root, prima del cambio di uid.
//
// Un host senza CAP_SETPCAP (il container di compose, con cap_drop: ALL)
// non può restringerlo: per un plugin che lascia root non è un problema,
// perché con no_new_privs e senza file capability non può riacquistare
// nulla, e il permitted si riduce comunque alle concesse. Un plugin che
// resta root (PLUGIN_UID=0) invece avrebbe tutto il bounding set alla exec:
// lì l'errore ferma il plugin.
func restringiBounding(caps []uint, uid int) error {
	if len(caps) == 0 {
		return nil
	}
	for c := uint(0); c <= capUltima; c++ {
		if capIn(caps, c) {
			continue
		}
		if err := unix.Prctl(unix.PR_CAPBSET_DROP, uintptr(c), 0, 0, 0); err != nil {
			if errors.Is(err, unix.EINVAL) {
				break // oltre l'ultima capability del kernel
			}
			if errors.Is(err, unix.EPERM) && uid != 0 {
				break
			}
			return fmt.Errorf("bounding set, capability %d: %w", c, err)
		}
	}
	// Le concesse devono esserci: un host senza (un container senza cap_add)
	// non le può dare, e il plugin non parte invece di girare a metà.
	for _, c := range caps {
		if v, err := unix.PrctlRetInt(unix.PR_CAPBSET_READ, uintptr(c), 0, 0, 0); err != nil || v != 1 {
			return fmt.Errorf("la capability %s concessa al plugin non è disponibile all'host: aggiungila al container (cap_add)", nomeCapability(c))
		}
	}
	return nil
}

// nomeCapability è il nome di una capability concedibile, per i messaggi.
func nomeCapability(c uint) string {
	for n, v := range capabilitaConcedibili {
		if v == c {
			return n
		}
	}
	return strconv.FormatUint(uint64(c), 10)
}

// alzaCapabilities, dopo il cambio di uid, lascia al thread solo le
// capability concesse, in permitted, effective, inheritable e ambient, e
// verifica il risultato.
func alzaCapabilities(caps []uint) error {
	hdr := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var dati [2]unix.CapUserData
	for _, c := range caps {
		bit := uint32(1) << (c % 32)
		dati[c/32].Effective |= bit
		dati[c/32].Permitted |= bit
		dati[c/32].Inheritable |= bit
	}
	if err := unix.Capset(&hdr, &dati[0]); err != nil {
		return fmt.Errorf("capset delle capability concesse: %w (l'host le ha?)", err)
	}
	for _, c := range caps {
		if err := unix.Prctl(unix.PR_CAP_AMBIENT, unix.PR_CAP_AMBIENT_RAISE, uintptr(c), 0, 0); err != nil {
			return fmt.Errorf("ambient, %s: %w", nomeCapability(c), err)
		}
	}
	// Verifica: il thread deve avere esattamente le concesse.
	var letti [2]unix.CapUserData
	if err := unix.Capget(&hdr, &letti[0]); err != nil {
		return fmt.Errorf("capget: %w", err)
	}
	if letti != dati {
		return fmt.Errorf("capability del plugin diverse da quelle concesse")
	}
	return nil
}
