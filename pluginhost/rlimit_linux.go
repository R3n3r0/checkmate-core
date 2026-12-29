//go:build linux

package pluginhost

import (
	"fmt"
	"strconv"
	"strings"
	"syscall"

	"go-va-continous-scanner/logger"
	"golang.org/x/sys/unix"
)

// rlimit è un limite di risorse da applicare al plugin, con soft = hard: il
// plugin non deve poterlo rialzare.
type rlimit struct {
	resource int
	name     string
	value    uint64
}

// rlimitsFor traduce Limits nei limiti del kernel. È l'unico punto che decide
// quali rlimit si applicano, così il percorso con prlimit e quello del
// trampolino non possono divergere.
func rlimitsFor(lim Limits) []rlimit {
	var out []rlimit
	if lim.MemoryMB > 0 {
		// Si limita RLIMIT_DATA e non RLIMIT_AS: all'avvio il runtime Go riserva
		// una vasta arena virtuale PROT_NONE (page summary), che pesa
		// sull'address space ma non è memoria realmente allocata. Con RLIMIT_AS
		// il plugin muore prima ancora di partire ("failed to reserve page
		// summary memory"). RLIMIT_DATA conta invece le sole mappature anonime
		// scrivibili, cioè l'heap effettivo: è il limite che serve davvero.
		out = append(out, rlimit{unix.RLIMIT_DATA, "RLIMIT_DATA", uint64(lim.MemoryMB) << 20})
	}
	if lim.CPUSeconds > 0 {
		out = append(out, rlimit{unix.RLIMIT_CPU, "RLIMIT_CPU", uint64(lim.CPUSeconds)})
	}
	if lim.MaxOpenFiles > 0 {
		out = append(out, rlimit{unix.RLIMIT_NOFILE, "RLIMIT_NOFILE", uint64(lim.MaxOpenFiles)})
	}
	if lim.MaxFileSizeMB > 0 {
		out = append(out, rlimit{unix.RLIMIT_FSIZE, "RLIMIT_FSIZE", uint64(lim.MaxFileSizeMB) << 20})
	}
	return out
}

// applyRlimits imposta i limiti sul processo figlio già avviato tramite
// prlimit(2). È il percorso senza rootfs, dove non c'è un trampolino in cui
// impostarli prima della exec.
//
// C'è una finestra, fra la Start e la prlimit, in cui il plugin gira senza
// limiti: è breve (microsecondi) ma non nulla, e un plugin ostile potrebbe
// usarla per aprire descrittori o allocare prima che i limiti arrivino. Chi
// vuole i limiti garantiti fin dalla prima istruzione usa un rootfs: lì li
// imposta il trampolino, prima di eseguire il plugin.
func applyRlimits(pid int, lim Limits) {
	for _, rl := range rlimitsFor(lim) {
		v := unix.Rlimit{Cur: rl.value, Max: rl.value}
		if err := unix.Prlimit(pid, rl.resource, &v, nil); err != nil {
			logger.LogErrorWithLine(err, fmt.Sprintf("prlimit %s su pid %d", rl.name, pid))
		}
	}
}

// encodeRlimits serializza i limiti per passarli al trampolino via ambiente,
// come "risorsa=valore" separati da virgola.
func encodeRlimits(lim Limits) string {
	parts := []string{}
	for _, rl := range rlimitsFor(lim) {
		parts = append(parts, strconv.Itoa(rl.resource)+"="+strconv.FormatUint(rl.value, 10))
	}
	return strings.Join(parts, ",")
}

// setRlimitsFromEnv applica nel processo corrente i limiti serializzati da
// encodeRlimits. Lo usa il trampolino prima di lasciare i privilegi: da root
// può impostare qualunque valore, dopo potrebbe solo abbassarli.
//
// Si passa da syscall.Setrlimit e non da unix: per RLIMIT_NOFILE il runtime
// ricorda il valore originale e lo ripristinerebbe alla exec, a meno che il
// limite non venga impostato proprio con syscall.Setrlimit.
func setRlimitsFromEnv(encoded string) error {
	if encoded == "" {
		return nil
	}
	for _, kv := range strings.Split(encoded, ",") {
		k, v, ok := strings.Cut(kv, "=")
		res, errK := strconv.Atoi(k)
		val, errV := strconv.ParseUint(v, 10, 64)
		if !ok || errK != nil || errV != nil {
			return fmt.Errorf("limite di risorse malformato: %q", kv)
		}
		if err := setrlimit(res, val); err != nil {
			return fmt.Errorf("setrlimit %d=%d: %w", res, val, err)
		}
	}
	return nil
}

func setrlimit(resource int, value uint64) error {
	return syscall.Setrlimit(resource, &syscall.Rlimit{Cur: value, Max: value})
}
