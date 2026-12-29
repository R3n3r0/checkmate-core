package pluginhost

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"go-va-continous-scanner/plugincontract"
)

// SubprocessRunner esegue un plugin come processo separato e comunica via stdio
// con il protocollo WireRequest/WireResponse. È il runtime di default: isola il
// plugin dall'host, quindi un crash o un panic non compromettono lo scanner, ed
// è adatto anche a plugin non revisionati installati a runtime.
//
// Sandbox applicato: il plugin gira in un process group isolato (kill dell'intero
// albero), con timeout di avvio e per-chiamata, un tetto alla dimensione dei
// messaggi e — su Linux — limiti rigidi di memoria, CPU, descrittori e
// dimensione dei file (rlimit), più SIGKILL automatico se l'host muore.
//
// Quando il plugin ha un rootfs dedicato (Limits.RootDir) l'isolamento è più
// forte: chroot su quel rootfs e namespace propri di mount, PID, IPC e UTS. È
// così che un plugin può disporre delle proprie dipendenze di sistema senza che
// vengano installate sull'host: stanno nel rootfs, e da lì il plugin non vede
// né il filesystem né i processi dell'host. Resta come evoluzione futura
// seccomp.
//
// Il processo è supervisionato: se muore (crash, limite di CPU esaurito,
// ucciso per un timeout o per un messaggio fuori misura) la chiamata
// successiva lo riavvia in modo trasparente, con gli stessi limiti. I
// riavvii ravvicinati senza una chiamata riuscita in mezzo vengono distanziati
// (backoff), così un plugin che muore appena parte non entra in un ciclo di
// avvii a vuoto.
type SubprocessRunner struct {
	manifest plugincontract.Manifest
	path     string
	limits   Limits
	// ambiti dice se il processo applica Input.NetScope
	// (Handshake.NetScope): lo dice l'handshake del processo che gira.
	ambiti atomic.Bool

	// turno serializza le chiamate sullo stesso processo. È un canale e non un
	// mutex perché chi aspetta il proprio turno deve poter rinunciare quando
	// il suo ctx scade.
	turno chan struct{}

	// ambitoTurno serializza, in modalità NetnsAmbito, l'intera finestra
	// "applica l'ambito → esegui → ripristina default-deny": senza, due Execute
	// concorrenti sullo stesso processo (unico netns) si sovrascriverebbero il
	// set nft e un'esecuzione girerebbe sotto l'ambito di un'altra. Come turno è
	// un canale, per rispettare la cancellazione del ctx di chi aspetta.
	ambitoTurno chan struct{}

	mu     sync.Mutex // protegge i campi sotto
	proc   *pluginProc
	closed bool
	// morti conta le terminazioni consecutive senza una chiamata riuscita in
	// mezzo; prossimoAvvio è il primo istante in cui è ammesso un riavvio.
	morti         int
	prossimoAvvio time.Time
}

// ErrMessageTooLarge segnala un messaggio del plugin oltre Limits.MaxMessageBytes.
var ErrMessageTooLarge = errors.New("messaggio del plugin oltre il limite consentito")

// ErrRestartBackoff segnala che il plugin è morto di recente più volte di fila
// e il riavvio è rimandato.
var ErrRestartBackoff = errors.New("riavvio del plugin rimandato dopo terminazioni ripetute")

// Parametri del backoff fra riavvii: la prima terminazione si riavvia subito,
// le successive aspettano restartBackoffBase, poi il doppio, fino a
// restartBackoffMax. Variabili per poterle accorciare nei test.
var (
	restartBackoffBase = time.Second
	restartBackoffMax  = 30 * time.Second
)

// maxHandshakeBytes limita la prima riga del plugin: l'handshake è un oggetto
// di poche decine di byte.
const maxHandshakeBytes = 64 << 10

// Per lo stderr: righe più lunghe di così vengono troncate nel log (il resto
// viene comunque letto e scartato, così il plugin non resta bloccato su una
// pipe piena).
const maxStderrLine = 8 << 10

// LoadSubprocess avvia il plugin come subprocess con i limiti di default.
func LoadSubprocess(path string) (*SubprocessRunner, error) {
	return LoadSubprocessWithLimits(path, DefaultLimits())
}

// LoadSubprocessWithLimits avvia il plugin applicando i limiti indicati, legge
// l'handshake (con timeout), ne verifica la compatibilità e mette in cache il
// manifest.
func LoadSubprocessWithLimits(path string, limits Limits) (*SubprocessRunner, error) {
	p, m, err := startPlugin(path, limits)
	if err != nil {
		return nil, err
	}
	r := &SubprocessRunner{
		manifest:    m,
		path:        path,
		limits:      limits,
		turno:       make(chan struct{}, 1),
		ambitoTurno: make(chan struct{}, 1),
		proc:        p,
	}
	r.ambiti.Store(p.netScope)
	return r, nil
}

// ApplicaAmbiti dice se il plugin applica gli ambiti autorizzati
// dell'esecuzione (Input.NetScope): l'SDK lo dice nell'handshake. Un
// plugin che non usa plugincontract/serve, o costruito con una versione che
// non li conosce, li ignorerebbe.
func (r *SubprocessRunner) ApplicaAmbiti() bool               { return r.ambiti.Load() }
func (r *SubprocessRunner) Manifest() plugincontract.Manifest { return r.manifest }
func (r *SubprocessRunner) Runtime() Runtime                  { return RuntimeSubprocess }

func (r *SubprocessRunner) Execute(ctx context.Context, in plugincontract.Input) (plugincontract.Output, error) {
	resp, err := r.roundTrip(ctx, plugincontract.WireRequest{Method: plugincontract.MethodExecute, Input: &in})
	if err != nil {
		return plugincontract.Output{}, err
	}
	if !resp.OK {
		return plugincontract.Output{}, fmt.Errorf("errore nel plugin %q: %s", r.manifest.Name, resp.Error)
	}
	if resp.Output == nil {
		return plugincontract.Output{}, nil
	}
	return *resp.Output, nil
}
