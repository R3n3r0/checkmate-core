//go:build linux

package pluginhost

import (
	"bytes"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// ip esegue un comando iproute2 nel netns del container (quello dell'host).
func (h *netnsHandle) ip(args ...string) error { return eseguiComando("", "ip", args...) }

// ipNetns esegue un comando iproute2 dentro il netns del processo pid, via
// nsenter (il netns è anonimo, senza nome, quindi non si usa `ip netns exec`).
func (h *netnsHandle) ipNetns(pid int, args ...string) error {
	return eseguiComando("", "nsenter", append([]string{"-t", strconv.Itoa(pid), "-n", "ip"}, args...)...)
}

// nftNetns esegue un comando nft dentro il netns del processo pid.
func (h *netnsHandle) nftNetns(pid int, args ...string) error {
	return eseguiComando("", "nsenter", append([]string{"-t", strconv.Itoa(pid), "-n", "nft"}, args...)...)
}

// applicaRulesetNetns applica un ruleset nft (da stdin) dentro il netns del
// processo pid.
func (h *netnsHandle) applicaRulesetNetns(pid int, ruleset string) error {
	return eseguiComando(ruleset, "nsenter", "-t", strconv.Itoa(pid), "-n", "nft", "-f", "-")
}

// applicaNftHost applica un ruleset nft (da stdin) nel netns del container.
func (h *netnsHandle) applicaNftHost(ruleset string) error {
	return eseguiComando(ruleset, "nft", "-f", "-")
}

// eseguiComando lancia un comando di sistema con un eventuale stdin, con un
// timeout breve. L'errore include stderr troncato, per i log.
func eseguiComando(stdin, nome string, args ...string) error {
	cmd := exec.Command(nome, args...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	var errb bytes.Buffer
	cmd.Stderr = &errb
	// Timeout difensivo: ip/nft/nsenter sono veloci, un comando appeso non deve
	// bloccare l'avvio del plugin.
	done := make(chan error, 1)
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("%s: %w", nome, err)
	}
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		if err != nil {
			return fmt.Errorf("%s %s: %w (%s)", nome, strings.Join(args, " "), err, strings.TrimSpace(tronca(errb.String(), 300)))
		}
		return nil
	case <-time.After(10 * time.Second):
		_ = cmd.Process.Kill()
		<-done
		return fmt.Errorf("%s: timeout", nome)
	}
}

// tronca riduce s a n byte al massimo (per i log).
func tronca(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
