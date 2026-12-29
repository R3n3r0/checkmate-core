package pluginhost

import (
	"context"
	"errors"
	"fmt"
	"go-va-continous-scanner/logger"
	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/services/metrics"
	"time"
)

// roundTrip invia una richiesta e attende una risposta, serializzando l'accesso
// al processo e rispettando la cancellazione/timeout di ctx, anche mentre si
// aspetta il turno. Se ctx scade a richiesta inviata, o la risposta è
// illeggibile, il processo viene ucciso: lo stdio sarebbe ormai
// desincronizzato e il plugin va considerato inaffidabile. Alla chiamata
// successiva verrà riavviato.
func (r *SubprocessRunner) roundTrip(ctx context.Context, req plugincontract.WireRequest) (plugincontract.WireResponse, error) {
	select {
	case r.turno <- struct{}{}:
	case <-ctx.Done():
		return plugincontract.WireResponse{}, fmt.Errorf("plugin %q occupato da un'altra chiamata: %w", r.path, ctx.Err())
	}
	defer func() { <-r.turno }()

	p, err := r.processo()
	if err != nil {
		return plugincontract.WireResponse{}, err
	}

	resp, err := p.call(ctx, req, r.limits.maxMessageBytes())
	if err != nil {
		r.termina(p, err.Error())
		switch {
		case ctx.Err() != nil:
			r.guasto(metrics.GuastoTimeout)
		case errors.Is(err, ErrMessageTooLarge):
			r.guasto(metrics.GuastoMessaggio)
		default:
			r.guasto(metrics.GuastoProtocollo)
		}
		if ctx.Err() != nil {
			return plugincontract.WireResponse{}, fmt.Errorf("plugin %q interrotto, processo terminato: %w", r.path, ctx.Err())
		}
		return plugincontract.WireResponse{}, fmt.Errorf("plugin %q: %w", r.path, err)
	}

	// Una risposta valida, anche se di errore applicativo, dimostra che il
	// processo funziona: il contatore delle terminazioni riparte da zero.
	r.mu.Lock()
	r.morti = 0
	r.mu.Unlock()
	return resp, nil
}

// processo ritorna il processo vivo del plugin, riavviandolo se è morto. Va
// chiamato tenendo il turno.
func (r *SubprocessRunner) processo() (*pluginProc, error) {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return nil, fmt.Errorf("plugin %q già chiuso", r.path)
	}
	p := r.proc
	r.mu.Unlock()

	if p != nil {
		if !p.exited() && !childExited(p.cmd.Process.Pid) {
			return p, nil
		}
		// Morto fra una chiamata e l'altra (crash, RLIMIT_CPU...).
		r.termina(p, "processo terminato: "+p.exitStatus())
		r.guasto(metrics.GuastoUscita)
	}

	r.mu.Lock()
	if attesa := time.Until(r.prossimoAvvio); attesa > 0 {
		r.mu.Unlock()
		r.guasto(metrics.GuastoBackoff)
		return nil, fmt.Errorf("plugin %q: %w (prossimo tentativo fra %s)", r.path, ErrRestartBackoff, attesa.Round(time.Millisecond))
	}
	r.mu.Unlock()

	np, m, err := startPlugin(r.path, r.limits)
	if err == nil && (m.Name != r.manifest.Name || m.Version != r.manifest.Version) {
		// Il binario è cambiato sotto i piedi: non è più il plugin registrato.
		np.kill()
		err = fmt.Errorf("al riavvio il plugin %q si presenta come %s@%s invece di %s@%s",
			r.path, m.Name, m.Version, r.manifest.Name, r.manifest.Version)
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	if err != nil {
		r.registraMorte()
		r.guasto(metrics.GuastoAvvio)
		return nil, fmt.Errorf("riavvio del plugin %q fallito: %w", r.path, err)
	}
	if r.closed {
		// Close arrivata durante il riavvio: il nuovo processo non serve più.
		np.kill()
		return nil, fmt.Errorf("plugin %q già chiuso", r.path)
	}
	r.proc = np
	r.ambiti.Store(np.netScope)
	logger.LogInfo(fmt.Sprintf("plugin %s riavviato (terminazioni consecutive: %d)", r.path, r.morti))
	return np, nil
}

// termina uccide il processo indicato e, se è ancora quello corrente, lo
// stacca dal runner e conta la terminazione per il backoff.
func (r *SubprocessRunner) termina(p *pluginProc, motivo string) {
	p.kill()
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.proc != p {
		return
	}
	r.proc = nil
	if r.closed {
		return
	}
	r.registraMorte()
	logger.LogInfo(fmt.Sprintf("plugin %s terminato (%s, uscita: %s): verrà riavviato alla prossima chiamata",
		r.path, sanitizeLog(motivo), p.exitStatus()))
}

// guasto conta un guasto del processo isolato nelle metriche
// (checkmate_plugin_sandbox_failures_total). La label è il nome del manifest,
// non il percorso del binario: un insieme piccolo e stabile.
func (r *SubprocessRunner) guasto(motivo string) {
	metrics.GuastiSandbox.Inc(r.manifest.Name, motivo)
}

// registraMorte aggiorna contatore e backoff. Va chiamata con r.mu acquisito.
func (r *SubprocessRunner) registraMorte() {
	r.morti++
	if r.morti <= 1 {
		r.prossimoAvvio = time.Time{} // la prima si riavvia subito
		return
	}
	attesa := restartBackoffBase
	for i := 2; i < r.morti && attesa < restartBackoffMax; i++ {
		attesa *= 2
	}
	r.prossimoAvvio = time.Now().Add(min(attesa, restartBackoffMax))
}

// Close termina il subprocess. Idempotente. Non aspetta il turno: una
// chiamata in corso su un plugin bloccato viene interrotta, non attesa.
func (r *SubprocessRunner) Close() error {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return nil
	}
	r.closed = true
	p := r.proc
	r.proc = nil
	r.mu.Unlock()
	if p != nil {
		p.kill()
	}
	return nil
}
