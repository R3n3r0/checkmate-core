//go:build !linux

package pluginhost

// applyRlimits è un no-op fuori da Linux: i limiti rigidi per processo figlio
// (prlimit) non sono disponibili in modo portabile. Restano attivi
// l'isolamento di process group, il timeout di avvio, il timeout per chiamata
// e il tetto sulla dimensione dei messaggi.
func applyRlimits(pid int, lim Limits) {}
