//go:build unix

package pluginhost

import (
	"bytes"
	"context"
	"errors"
	"io"
	"testing"
	"time"

	"go-va-continous-scanner/logger"
	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/services/metrics"
)

// TestCrashLoopBackoff verifica che un plugin che muore a ogni chiamata non
// venga riavviato all'infinito a raffica: dalla seconda terminazione di fila
// il riavvio aspetta, e nel frattempo le chiamate falliscono subito.
func TestCrashLoopBackoff(t *testing.T) {
	logger.InitLogger()
	bin := buildTestPlugin(t, misbehavingPluginSource)

	restartBackoffBase = 300 * time.Millisecond
	t.Cleanup(func() { restartBackoffBase = time.Second })

	r, err := LoadSubprocessWithLimits(bin, testLimits())
	if err != nil {
		t.Fatalf("avvio: %v", err)
	}
	defer r.Close()

	nome := r.manifest.Name
	backoffPrima := metrics.GuastiSandbox.Valore(nome, metrics.GuastoBackoff)
	protocolloPrima := metrics.GuastiSandbox.Valore(nome, metrics.GuastoProtocollo)
	if _, err := callMode(r, 10*time.Second, "crash"); err == nil {
		t.Fatal("il crash doveva far fallire la chiamata")
	}
	// Prima terminazione: riavvio immediato (e nuovo crash).
	if _, err := callMode(r, 10*time.Second, "crash"); err == nil || errors.Is(err, ErrRestartBackoff) {
		t.Fatalf("la prima terminazione doveva riavviare subito, ottenuto %v", err)
	}
	// Seconda di fila: ora si aspetta.
	start := time.Now()
	_, err = callMode(r, 10*time.Second, "pid")
	if !errors.Is(err, ErrRestartBackoff) {
		t.Fatalf("atteso ErrRestartBackoff, ottenuto %v", err)
	}
	if time.Since(start) > time.Second {
		t.Fatal("durante il backoff la chiamata deve fallire subito")
	}
	if got := metrics.GuastiSandbox.Valore(nome, metrics.GuastoBackoff); got != backoffPrima+1 {
		t.Fatalf("il backoff va contato fra i guasti del sandbox: %v invece di %v", got, backoffPrima+1)
	}
	if got := metrics.GuastiSandbox.Valore(nome, metrics.GuastoProtocollo); got != protocolloPrima+2 {
		t.Fatalf("i due crash a metà chiamata vanno contati: %v invece di %v", got, protocolloPrima+2)
	}

	time.Sleep(350 * time.Millisecond)
	if _, err := callMode(r, 10*time.Second, "pid"); err != nil {
		t.Fatalf("passato il backoff il plugin doveva ripartire: %v", err)
	}
	r.mu.Lock()
	morti := r.morti
	r.mu.Unlock()
	if morti != 0 {
		t.Fatalf("una chiamata riuscita deve azzerare il contatore, vale %d", morti)
	}
}

// TestCloseInterrompeChiamata verifica che Close non resti in attesa di una
// chiamata bloccata e che dopo Close il runner non riparta.
func TestCloseInterrompeChiamata(t *testing.T) {
	logger.InitLogger()
	bin := buildTestPlugin(t, misbehavingPluginSource)

	r, err := LoadSubprocessWithLimits(bin, testLimits())
	if err != nil {
		t.Fatalf("avvio: %v", err)
	}
	pid := currentPid(r)
	errc := make(chan error, 1)
	go func() {
		_, err := r.Execute(context.Background(), plugincontract.Input{Data: map[string]any{"mode": "hang"}})
		errc <- err
	}()
	time.Sleep(300 * time.Millisecond)
	_ = r.Close()
	select {
	case err := <-errc:
		if err == nil {
			t.Fatal("la chiamata interrotta da Close doveva fallire")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Close non ha sbloccato la chiamata in corso")
	}
	waitGone(t, pid, 5*time.Second)
	if _, err := callMode(r, time.Second, "pid"); err == nil {
		t.Fatal("dopo Close il plugin non deve ripartire")
	}
}

// TestStderrNonBloccaIlPlugin verifica che una riga di stderr enorme non
// fermi l'inoltro dei log: il plugin deve poter continuare a scrivere e
// rispondere.
func TestStderrNonBloccaIlPlugin(t *testing.T) {
	logger.InitLogger()
	bin := buildTestPlugin(t, misbehavingPluginSource)

	r, err := LoadSubprocessWithLimits(bin, testLimits())
	if err != nil {
		t.Fatalf("avvio: %v", err)
	}
	defer r.Close()
	if _, err := callMode(r, 30*time.Second, "stderr"); err != nil {
		t.Fatalf("il plugin si è bloccato scrivendo su stderr: %v", err)
	}
}

// TestForwardStderrDrena verifica a livello di unità che l'inoltro dello
// stderr legga tutto fino alla chiusura, anche dopo righe oltre il limite.
func TestForwardStderrDrena(t *testing.T) {
	logger.InitLogger()
	pr, pw := io.Pipe()
	done := make(chan struct{})
	go func() {
		forwardStderr("test", pr)
		close(done)
	}()
	scritto := make(chan error, 1)
	go func() {
		_, err := pw.Write(bytes.Repeat([]byte("z"), 4<<20))
		if err == nil {
			_, err = pw.Write([]byte("\nultima riga\n"))
		}
		pw.Close()
		scritto <- err
	}()
	select {
	case err := <-scritto:
		if err != nil {
			t.Fatalf("scrittura: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("lo stderr non viene più letto: il plugin resterebbe bloccato")
	}
	<-done
}
