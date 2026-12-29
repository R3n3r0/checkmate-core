package pluginhost

import (
	"context"
	"fmt"
	"go-va-continous-scanner/plugins/netguard"
	"net"
)

// ApriListenerNetns apre, per un plugin che gira in un netns-proxy
// (Limits.NetnsMode == NetnsProxy), un listener TCP dentro quel netns, su cui
// l'host fa ascoltare il proxy netguard dell'esecuzione (netns_linux.go). Il
// proxy accetta da lì (socket legato al netns del plugin) e dialoga verso
// l'esterno dal netns dell'host.
//
// Ritorna (nil, nil) quando il plugin NON gira in un netns-proxy — nessun netns
// (flag spento, o preparazione ripiegata su NetnsOff), modalità ambito, o fuori
// da Linux — e in quel caso il chiamante usa il listener normale sull'host,
// come oggi.
func (r *SubprocessRunner) ApriListenerNetns() (net.Listener, error) {
	r.mu.Lock()
	p := r.proc
	r.mu.Unlock()
	if p == nil || p.netns == nil {
		return nil, nil
	}
	return p.netns.apriListener()
}

// ConfiguraAmbitoNetns, per un plugin che gira in un netns-ambito
// (Limits.NetnsMode == NetnsAmbito, scanner raw), (ri)applica alle regole nft
// del netns gli IP/reti dell'ambito del team di questa esecuzione: così nel
// netns passano solo i bersagli autorizzati, preservando UDP/raw. Ritorna la
// funzione che a fine esecuzione ripristina il default-deny.
//
// Ritorna (nil, nil) quando il plugin NON gira in un netns-ambito — nessun netns
// (flag spento o preparazione ripiegata), modalità proxy, o fuori da Linux — e
// in quel caso il confinamento di rete resta quello attuale (controllo
// preventivo dei bersagli della policy), come oggi.
func (r *SubprocessRunner) ConfiguraAmbitoNetns(ctx context.Context, ambito *netguard.Ambito) (func(), error) {
	r.mu.Lock()
	p := r.proc
	r.mu.Unlock()
	if p == nil || p.netns == nil {
		return nil, nil
	}
	// Prende il turno dell'ambito e lo tiene per tutta l'esecuzione: la Execute
	// che segue, e il suo ripristino, girano senza che un'altra chiamata possa
	// riscrivere il set nft di questo netns in mezzo. Chi aspetta rinuncia se il
	// suo ctx scade.
	select {
	case r.ambitoTurno <- struct{}{}:
	case <-ctx.Done():
		return nil, fmt.Errorf("plugin %q occupato da un'altra chiamata in ambito: %w", r.path, ctx.Err())
	}
	ripristina, err := p.netns.applicaAmbito(ambito)
	if err != nil {
		<-r.ambitoTurno
		return nil, err
	}
	if ripristina == nil {
		// Netns presente ma non in modalità ambito (es. proxy): niente set nft da
		// serializzare, torna il no-op di sempre.
		<-r.ambitoTurno
		return nil, nil
	}
	return func() {
		ripristina()
		<-r.ambitoTurno
	}, nil
}
