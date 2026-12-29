package pluginhost

import (
	"context"
	"fmt"
	"go-va-continous-scanner/logger"
	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/netguard"
)

// ConEffetto ritorna gli ID delle entry il cui manifest ha l'effetto e
// (plugincontract.Manifest.HasEffect, con il default prudente per chi non
// dichiara), nell'ordine di entries.
func ConEffetto(entries []Entry, e plugincontract.Effect) []string {
	var out []string
	for _, en := range entries {
		if en.Manifest.HasEffect(e) {
			out = append(out, en.ID)
		}
	}
	return out
}

// Execute individua il plugin per ID ed esegue.
func (r *Registry) Execute(ctx context.Context, id string, in plugincontract.Input) (plugincontract.Output, error) {
	r.mu.RLock()
	e, ok := r.entries[id]
	r.mu.RUnlock()
	if !ok {
		return plugincontract.Output{}, fmt.Errorf("plugin %q non trovato", id)
	}
	// Un ingresso che richiede un'approvazione accetta solo un valore che
	// l'engine ha visto uscire da approval-gate: un chiamante qualunque
	// (POST /api/plugins/execute, un agente) non può fornirlo da sé.
	if err := VerificaApprovazione(ctx, e.Manifest, in.Data); err != nil {
		return plugincontract.Output{}, err
	}
	// Gli ambiti in "applica" li applica il plugin, con netguard: un runner
	// che non li riceve (un .so, un SDK che non li conosce) non parte. La
	// policy lo nega già (policy.Richiesta.SenzaAmbiti); questo è il
	// controllo per chi chiama Execute senza passare dalla policy.
	var ambito *netguard.Ambito
	if in.NetScope != nil {
		ambito = netguard.NuovoAmbito(in.NetScope.Targets, in.NetScope.Mode)
		if !ambito.Registra() && senzaAmbitiDi(e.runner) {
			return plugincontract.Output{}, fmt.Errorf("il plugin %q non applica gli ambiti autorizzati dell'esecuzione (runtime %s, o SDK che non li conosce) e il team è in modalità applica: non parte", id, e.Runtime)
		}
		// Il proxy spento lascia gli strumenti esterni del plugin senza
		// ambiti: in applica non parte, in registra parte e si scrive.
		if senzaProxyNetguard(e.Manifest) {
			if !ambito.Registra() {
				return plugincontract.Output{}, fmt.Errorf("il plugin %q chiede il proxy netguard per gli strumenti che lancia, ma è spento (%s=0): senza proxy le loro connessioni non hanno gli ambiti autorizzati e il team è in modalità applica: non parte", id, envProxyNetguard)
			}
			logger.LogInfo(fmt.Sprintf("plugin %s: solo registra: proxy netguard spento (%s=0), gli strumenti che lancia si collegano senza gli ambiti autorizzati", id, envProxyNetguard))
		}
	}
	// La URL del proxy la mette solo l'host: un valore arrivato dal chiamante
	// porterebbe il traffico dello strumento a un proxy qualunque.
	in.Proxy = ""
	if e.Manifest.NetguardProxy && proxyNetguardAttivo() {
		// Se il plugin gira in un netns-proxy (netns.go, modalità NetnsProxy) il
		// proxy ascolta DENTRO quel netns: l'unica uscita del netns è il proxy.
		// Altrimenti (flag spento, fallback, o fuori da Linux) il proxy ascolta
		// sull'host come sempre, e il plugin lo raggiunge perché condivide la
		// rete del container.
		ln, err := listenerNetnsDi(e.runner)
		if err != nil {
			return plugincontract.Output{}, fmt.Errorf("listener del netns per %q: %w", id, err)
		}
		var p *netguard.Proxy
		if ln != nil {
			p, err = avviaProxyNetguardSuListener(ambito, ln)
		} else {
			p, err = avviaProxyNetguard(ambito)
		}
		if err != nil {
			if ln != nil {
				_ = ln.Close()
			}
			return plugincontract.Output{}, fmt.Errorf("proxy netguard per %q non avviato: %w", id, err)
		}
		defer chiudiProxyNetguard(id, p)
		in.Proxy = p.URL()
	}
	// Scanner raw in netns-ambito (netns.go, NetnsAmbito): le regole nft del
	// netns consentono solo gli IP/reti dell'ambito del team di questa
	// esecuzione, preservando UDP/raw. Si (ri)configurano ora e si ripristina il
	// default-deny a fine chiamata. A netns spento (o per un plugin non in
	// ambito) è un no-op e il confinamento resta quello attuale.
	if ripristina, err := configuraAmbitoNetnsDi(ctx, e.runner, ambito); err != nil {
		return plugincontract.Output{}, fmt.Errorf("configurazione del netns-ambito per %q: %w", id, err)
	} else if ripristina != nil {
		defer ripristina()
	}
	return e.runner.Execute(ctx, in)
}
