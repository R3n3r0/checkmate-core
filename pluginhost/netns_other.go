//go:build !linux

package pluginhost

import (
	"errors"
	"net"
	"os/exec"

	"go-va-continous-scanner/plugins/netguard"
)

// Fuori da Linux i network namespace non esistono: netnsHandle è uno stub senza
// stato e predisponiNetns non fa nulla. Questo garantisce che i chiamanti
// (subprocess_runner.go, registry.go) compilino su darwin e che, a prescindere
// dal flag, il comportamento resti quello attuale (nessun netns). La modalità
// diversa da NetnsOff non dovrebbe arrivare qui — RisolviNetnsMode la calcola a
// partire dal flag, e il confinamento reale è solo Linux/Docker — ma se arriva
// la si ignora in silenzio invece di rompere l'esecuzione.
type netnsHandle struct{}

// errNetnsNonSupportato segnala che il netns non è disponibile su questa
// piattaforma. È un errore "di netns" (vedi èErroreNetns) così il chiamante può
// ripiegare sul comportamento attuale.
var errNetnsNonSupportato = errors.New("network namespace per plugin non supportato fuori da Linux")

// predisponiNetns è un no-op fuori da Linux: ritorna sempre un handle nullo, mai
// un errore, così da non alterare il percorso di avvio.
func predisponiNetns(_ *exec.Cmd, _ Limits) (*netnsHandle, error) { return nil, nil }

func (h *netnsHandle) chiudiLatoFiglio()   {}
func (h *netnsHandle) configura(int) error { return errNetnsNonSupportato }
func (h *netnsHandle) abort()              {}
func (h *netnsHandle) teardown()           {}
func (h *netnsHandle) apriListener() (net.Listener, error) {
	return nil, errNetnsNonSupportato
}

// applicaAmbito è un no-op fuori da Linux: nessun netns, nessuna regola nft.
func (h *netnsHandle) applicaAmbito(*netguard.Ambito) (func(), error) {
	return nil, nil
}

// èErroreNetns indica se err viene dalla preparazione del netns: fuori da Linux
// solo errNetnsNonSupportato.
func èErroreNetns(err error) bool { return errors.Is(err, errNetnsNonSupportato) }
