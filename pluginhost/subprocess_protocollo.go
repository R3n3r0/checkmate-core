package pluginhost

import (
	"context"
	"encoding/json"
	"fmt"
	"go-va-continous-scanner/logger"
	"go-va-continous-scanner/plugincontract"
	"time"
)

// handshake legge la prima riga del plugin e ne richiede il manifest, entrambi
// entro StartupTimeout, e verifica compatibilità e requisiti.
func (p *pluginProc) handshake(limits Limits) (plugincontract.Manifest, error) {
	var none plugincontract.Manifest

	ctx := context.Background()
	if limits.StartupTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, limits.StartupTimeout)
		defer cancel()
	}

	// Handshake: prima riga di stdout, con timeout d'avvio per non restare
	// bloccati su un binario che non parla il protocollo.
	line, err := p.readLine(ctx, maxHandshakeBytes)
	if err != nil {
		if ctx.Err() != nil {
			err = fmt.Errorf("timeout di avvio (%s) in attesa dell'handshake", limits.StartupTimeout)
		}
		return none, fmt.Errorf("handshake da %q fallito: %w", p.path, err)
	}
	var hs plugincontract.Handshake
	if err := json.Unmarshal(line, &hs); err != nil || hs.Magic != plugincontract.HandshakeMagic {
		return none, fmt.Errorf("handshake non valido da %q", p.path)
	}
	if hs.APIVersion != plugincontract.APIVersion {
		return none, &IncompatibleError{Name: p.path, Got: hs.APIVersion, Want: plugincontract.APIVersion}
	}
	p.netScope = hs.NetScope

	// Richiedi il manifest e mettilo in cache. Anche questo entro il timeout
	// d'avvio: un plugin che saluta e poi tace non deve bloccare il caricamento.
	resp, err := p.call(ctx, plugincontract.WireRequest{Method: plugincontract.MethodManifest}, limits.maxMessageBytes())
	if err != nil {
		return none, fmt.Errorf("manifest da %q: %w", p.path, err)
	}
	if !resp.OK || resp.Manifest == nil {
		return none, fmt.Errorf("manifest da %q non disponibile: %s", p.path, resp.Error)
	}
	if err := checkAPIVersion(*resp.Manifest); err != nil {
		return none, err
	}

	// Le dipendenze di sistema si verificano solo ora: il manifest le dichiara e
	// lo si conosce dopo l'handshake. Va bene, perché servono al plugin quando
	// esegue, non quando parte (il binario del plugin è autosufficiente).
	//
	// Un plugin che dichiara Requires senza avere un rootfs che le contenga non
	// viene caricato: eseguirlo lo porterebbe a cercare quei comandi altrove,
	// vanificando l'isolamento. Meglio un errore chiaro adesso che una
	// scansione che fallisce a metà.
	if missing := MissingRequirements(limits.RootDir, resp.Manifest.Requires); len(missing) > 0 {
		return none, &MissingRequirementsError{
			Plugin:  resp.Manifest.Name,
			RootDir: limits.RootDir,
			Missing: missing,
		}
	}
	// Le capability concesse le ha già, perché si applicano prima della exec:
	// se il manifest non le dichiara il plugin si ferma qui, prima di
	// eseguire qualunque richiesta.
	if err := capabilitiesDichiarate(limits, *resp.Manifest); err != nil {
		return none, err
	}
	return *resp.Manifest, nil
}

// call invia una richiesta e legge la risposta, entro ctx. Scrittura e
// lettura stanno nella stessa goroutine: anche la scrittura può bloccarsi, se
// il plugin non legge stdin e la pipe è piena. Allo scadere di ctx ritorna
// subito; la goroutine si sblocca quando il chiamante uccide il processo.
func (p *pluginProc) call(ctx context.Context, req plugincontract.WireRequest, maxBytes int) (plugincontract.WireResponse, error) {
	payload, err := json.Marshal(req)
	if err != nil {
		return plugincontract.WireResponse{}, err
	}

	type result struct {
		resp plugincontract.WireResponse
		err  error
	}
	done := make(chan result, 1)
	go func() {
		if _, err := p.stdin.Write(append(payload, '\n')); err != nil {
			done <- result{err: fmt.Errorf("scrittura richiesta: %w", err)}
			return
		}
		line, err := readMessage(p.stdout, maxBytes)
		if err != nil {
			done <- result{err: fmt.Errorf("lettura risposta: %w", err)}
			return
		}
		var resp plugincontract.WireResponse
		if err := json.Unmarshal(line, &resp); err != nil {
			done <- result{err: fmt.Errorf("risposta non valida: %w", err)}
			return
		}
		done <- result{resp: resp}
	}()

	select {
	case <-ctx.Done():
		return plugincontract.WireResponse{}, ctx.Err()
	case res := <-done:
		return res.resp, res.err
	}
}

// readLine legge una riga da stdout entro ctx, con il tetto indicato.
func (p *pluginProc) readLine(ctx context.Context, maxBytes int) ([]byte, error) {
	type res struct {
		line []byte
		err  error
	}
	ch := make(chan res, 1)
	go func() {
		line, err := readMessage(p.stdout, maxBytes)
		ch <- res{line, err}
	}()
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case r := <-ch:
		return r.line, r.err
	}
}

// exited indica se il processo è già terminato.
func (p *pluginProc) exited() bool {
	select {
	case <-p.done:
		return true
	default:
		return false
	}
}

// exitStatus descrive come è terminato il processo ("signal: killed",
// "exit status 2"...), o "in esecuzione".
func (p *pluginProc) exitStatus() string {
	if !p.exited() {
		return "in esecuzione"
	}
	if p.state != nil {
		return p.state.String()
	}
	if p.waitErr != nil {
		return p.waitErr.Error()
	}
	return "sconosciuta"
}

// kill termina l'intero albero del processo e ne rilascia le pipe.
// Idempotente, e sicura anche se il processo è già morto da sé.
func (p *pluginProc) kill() {
	p.killOnce.Do(func() {
		_ = p.stdin.Close()
		killProcessTree(p.cmd) // termina l'intero process group
		select {
		case <-p.done:
		case <-time.After(5 * time.Second):
			logger.LogInfo(fmt.Sprintf("plugin %s: il processo non risulta terminato dopo SIGKILL", p.path))
		}
		// Risorse host-side del netns: il netns anonimo e i socket legati al
		// processo spariscono con lui (auto-GC), qui si fermano goroutine e pipe.
		// Idempotente, come la gestione del cgroup.
		p.netns.teardown()
		// Chiudere stdout sblocca una lettura ancora in corso. Lo stderr invece
		// si lascia scorrere fino in fondo, per non perdere le ultime righe
		// (spesso il motivo del crash); se qualcuno lo tiene aperto, si chiude
		// dopo un breve margine.
		_ = p.outF.Close()
		go func() {
			select {
			case <-p.stderrDone:
			case <-time.After(2 * time.Second):
			}
			_ = p.errF.Close()
		}()
	})
}
