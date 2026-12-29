package pluginhost

import (
	"context"
	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/netguard"
	"net"
)

// applicatoreAmbiti è implementato dai runner che sanno dire se applicano
// Input.NetScope: SubprocessRunner (dall'handshake) e SoRunner (mai). Un
// runner che non lo implementa (i nodi integrati, i finti dei test) si
// considera capace.
type applicatoreAmbiti interface {
	ApplicaAmbiti() bool
}

// senzaAmbitiDi dice se il runner non applica gli ambiti.
func senzaAmbitiDi(r Runner) bool {
	a, ok := r.(applicatoreAmbiti)
	return ok && !a.ApplicaAmbiti()
}

// listenerNetnsProxy è implementato dai runner che sanno aprire un listener
// dentro il netns del processo del plugin (SubprocessRunner). Gli altri (un
// .so, i finti dei test) non lo implementano e usano il proxy sull'host.
type listenerNetnsProxy interface {
	ApriListenerNetns() (net.Listener, error)
}

// listenerNetnsDi apre il listener nel netns del plugin se il runner lo
// supporta ed è in modalità proxy; (nil, nil) altrimenti (proxy sull'host).
func listenerNetnsDi(r Runner) (net.Listener, error) {
	if lp, ok := r.(listenerNetnsProxy); ok {
		return lp.ApriListenerNetns()
	}
	return nil, nil
}

// configuratoreAmbitoNetns è implementato dai runner che sanno applicare al
// netns del plugin le regole nft di un ambito (SubprocessRunner, modalità
// NetnsAmbito). Gli altri (un .so, i finti dei test) non lo implementano.
type configuratoreAmbitoNetns interface {
	ConfiguraAmbitoNetns(ctx context.Context, ambito *netguard.Ambito) (func(), error)
}

// configuraAmbitoNetnsDi applica all'eventuale netns-ambito del runner le regole
// dell'ambito dell'esecuzione; ritorna la funzione di ripristino (da chiamare a
// fine chiamata) o (nil, nil) se il runner non è in un netns-ambito. Il
// ripristino, tenuto fra applicazione ed esecuzione, serializza le Execute
// concorrenti sullo stesso netns (vedi SubprocessRunner.ConfiguraAmbitoNetns).
func configuraAmbitoNetnsDi(ctx context.Context, r Runner, ambito *netguard.Ambito) (func(), error) {
	if c, ok := r.(configuratoreAmbitoNetns); ok {
		return c.ConfiguraAmbitoNetns(ctx, ambito)
	}
	return nil, nil
}

// senzaProxyNetguard dice se il plugin chiede il proxy netguard
// (Manifest.NetguardProxy) e l'operatore l'ha spento (PLUGIN_NETGUARD_PROXY=0):
// gli strumenti esterni che lancia (trivy, cosign) fanno rete da soli, senza
// gli ambiti dell'esecuzione. Un plugin che dichiara RawNetwork resta fuori:
// la policy lo tratta già come chi fa rete fuori da netguard (in applica
// parte solo con un controllo preventivo pulito).
func senzaProxyNetguard(m plugincontract.Manifest) bool {
	return m.NetguardProxy && !m.RawNetwork && !proxyNetguardAttivo()
}
