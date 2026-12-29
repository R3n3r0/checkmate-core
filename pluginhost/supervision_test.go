//go:build unix

package pluginhost

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"testing"
	"time"

	"go-va-continous-scanner/logger"
	"go-va-continous-scanner/services/metrics"
)

// TestMessaggioFuoriMisura verifica che un plugin che scrive una risposta
// enorme senza a capo non riesca a far crescere la memoria dell'host: la
// lettura si ferma al tetto, il plugin viene ucciso e la chiamata fallisce.
// La chiamata successiva lo trova riavviato.
func TestMessaggioFuoriMisura(t *testing.T) {
	logger.InitLogger()
	bin := buildTestPlugin(t, misbehavingPluginSource)

	limits := testLimits()
	limits.MaxMessageBytes = 1 << 20
	r, err := LoadSubprocessWithLimits(bin, limits)
	if err != nil {
		t.Fatalf("avvio: %v", err)
	}
	defer r.Close()

	pid := currentPid(r)
	_, err = callMode(r, 20*time.Second, "big")
	if !errors.Is(err, ErrMessageTooLarge) {
		t.Fatalf("atteso ErrMessageTooLarge, ottenuto %v", err)
	}
	waitGone(t, pid, 5*time.Second)

	out, err := callMode(r, 20*time.Second, "pid")
	if err != nil {
		t.Fatalf("dopo il messaggio fuori misura il plugin doveva ripartire: %v", err)
	}
	if int(out.Data["pid"].(float64)) == pid {
		t.Fatal("risponde lo stesso processo che doveva essere stato ucciso")
	}
}

// TestHandshakeFuoriMisura verifica il tetto anche sulla prima riga: un
// binario che all'avvio scrive un fiume di byte senza a capo viene fermato
// subito, senza aspettare lo StartupTimeout.
func TestHandshakeFuoriMisura(t *testing.T) {
	logger.InitLogger()
	if runtime.GOOS == "windows" {
		t.Skip("script di shell non disponibili")
	}
	script := filepath.Join(t.TempDir(), "spam.sh")
	body := "#!/bin/sh\nwhile :; do printf 'xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx'; done\n"
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	_, err := LoadSubprocessWithLimits(script, Limits{StartupTimeout: 30 * time.Second})
	if !errors.Is(err, ErrMessageTooLarge) {
		t.Fatalf("atteso ErrMessageTooLarge, ottenuto %v", err)
	}
	if time.Since(start) > 15*time.Second {
		t.Fatalf("il tetto sull'handshake non ha fermato la lettura in tempo: %s", time.Since(start))
	}
}

// TestRiavvioDopoKill verifica la supervisione: un plugin ucciso da fuori
// (o dal kernel, per esempio per RLIMIT_CPU esaurito) viene riavviato in modo
// trasparente alla chiamata successiva.
func TestRiavvioDopoKill(t *testing.T) {
	logger.InitLogger()
	bin := buildTestPlugin(t, misbehavingPluginSource)

	r, err := LoadSubprocessWithLimits(bin, testLimits())
	if err != nil {
		t.Fatalf("avvio: %v", err)
	}
	defer r.Close()

	out, err := callMode(r, 10*time.Second, "pid")
	if err != nil {
		t.Fatalf("prima chiamata: %v", err)
	}
	pid := int(out.Data["pid"].(float64))
	if err := syscall.Kill(pid, syscall.SIGKILL); err != nil {
		t.Fatalf("kill: %v", err)
	}
	// Si aspetta che la morte sia osservabile dal runner: su Linux basta che il
	// figlio sia raccoglibile (childExited, anche prima che Process.Wait
	// ritorni), altrove serve Process.Wait. Un leader zombie i cui thread
	// stanno ancora uscendo non è ancora "morto" per nessuno dei due: è un
	// processo che sta morendo, e una chiamata in quell'istante fallirebbe.
	r.mu.Lock()
	p := r.proc
	r.mu.Unlock()
	deadline := time.Now().Add(5 * time.Second)
	for !p.exited() && !childExited(pid) {
		if time.Now().After(deadline) {
			t.Fatal("il runner non si è accorto della morte del plugin")
		}
		time.Sleep(5 * time.Millisecond)
	}

	out, err = callMode(r, 20*time.Second, "pid")
	if err != nil {
		t.Fatalf("dopo il kill il plugin doveva essere riavviato: %v", err)
	}
	if got := int(out.Data["pid"].(float64)); got == pid {
		t.Fatalf("risposto dal pid %d, che era stato ucciso", got)
	}
	if r.Manifest().Name != "misbehaving" {
		t.Fatalf("manifest perso al riavvio: %q", r.Manifest().Name)
	}
}

// TestTimeoutLiberaIlRunner verifica che un plugin che non risponde non
// tenga il runner occupato per sempre: allo scadere del ctx la chiamata
// ritorna, il processo viene ucciso, chi aspetta il turno può rinunciare e la
// chiamata successiva trova un processo nuovo.
func TestTimeoutLiberaIlRunner(t *testing.T) {
	logger.InitLogger()
	bin := buildTestPlugin(t, misbehavingPluginSource)

	// Due timeout di fila: il secondo riavvio sarà soggetto a backoff.
	restartBackoffBase = 100 * time.Millisecond
	t.Cleanup(func() { restartBackoffBase = time.Second })

	r, err := LoadSubprocessWithLimits(bin, testLimits())
	if err != nil {
		t.Fatalf("avvio: %v", err)
	}
	defer r.Close()

	pid := currentPid(r)
	timeoutPrima := metrics.GuastiSandbox.Valore(r.manifest.Name, metrics.GuastoTimeout)
	start := time.Now()
	_, err = callMode(r, 300*time.Millisecond, "hang")
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("atteso DeadlineExceeded, ottenuto %v", err)
	}
	if got := metrics.GuastiSandbox.Valore(r.manifest.Name, metrics.GuastoTimeout); got != timeoutPrima+1 {
		t.Fatalf("il timeout va contato fra i guasti del sandbox: %v invece di %v", got, timeoutPrima+1)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatalf("la chiamata non ha rispettato il timeout: %s", time.Since(start))
	}
	waitGone(t, pid, 5*time.Second)

	// Una chiamata bloccata non deve bloccare anche chi aspetta il turno.
	bloccata := make(chan error, 1)
	go func() {
		_, err := callMode(r, 2*time.Second, "hang")
		bloccata <- err
	}()
	time.Sleep(500 * time.Millisecond) // il tempo che la prima prenda il turno
	start = time.Now()
	_, err = callMode(r, 200*time.Millisecond, "pid")
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("chi aspetta il turno doveva arrendersi al suo timeout, ottenuto %v", err)
	}
	if time.Since(start) > 3*time.Second {
		t.Fatalf("l'attesa del turno non ha rispettato il timeout: %s", time.Since(start))
	}
	if err := <-bloccata; !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("la chiamata bloccata doveva scadere: %v", err)
	}

	time.Sleep(150 * time.Millisecond) // oltre il backoff

	if _, err := callMode(r, 20*time.Second, "pid"); err != nil {
		t.Fatalf("dopo i timeout il runner doveva tornare operativo: %v", err)
	}
}
