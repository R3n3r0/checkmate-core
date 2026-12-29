//go:build !linux

package pluginhost

// childExited fuori da Linux non ha un modo portabile di interrogare un figlio
// senza raccoglierlo: ci si affida solo alla goroutine di Process.Wait. Se il
// plugin muore fra due chiamate e la successiva arriva prima che la goroutine
// se ne accorga, quella chiamata fallisce e la seguente lo riavvia.
func childExited(int) bool { return false }
