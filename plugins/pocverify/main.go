// poc-verify costruisce, con l'aiuto di un LLM, una piccola prova di concetto
// (PoC) per ciascun finding arrivato dai nodi a monte ed esegue SOLO una
// verifica NON DISTRUTTIVA verso il bersaglio, emettendo un finding di
// conferma o smentita.
//
// CONFINE NON DISTRUTTIVO, garantito NEL CODICE e non solo nel prompt:
//
//   - L'esecuzione è limitata a una ALLOWLIST FISSA di controlli non
//     distruttivi implementati in Go in questo pacchetto (controlli.go): un
//     header HTTP mancante o debole, un valore riflesso con un marcatore
//     benigno (un nonce, MAI codice o script), il confronto di un banner o
//     versione da una singola risposta, la raggiungibilità di un servizio
//     (una connessione subito chiusa), il connection setup X11 senza
//     autorizzazione. Nessun payload che danneggia, nessun DoS, nessun brute
//     force, nessuna esfiltrazione, nessuna esecuzione di comandi.
//   - Il modello sceglie SOLO quale controllo dell'allowlist usare e pochi
//     parametri entro limiti stretti; non può far eseguire altro. Un controllo
//     fuori dall'allowlist viene RIFIUTATO (Esito.Eseguito falso), senza
//     aprire nessuna connessione.
//   - Il bersaglio della verifica è SEMPRE e SOLO l'asset del finding in
//     ingresso (bersaglio.go): host e porta si ricavano dal finding, mai da un
//     campo scelto dal modello o dai dati. Un host suggerito dal modello viene
//     ignorato.
//   - TUTTE le connessioni passano da netguard (Client/Dialer): così gli
//     ambiti autorizzati del team (policy, passo 6b) confinano le verifiche
//     connessione per connessione. Il plugin NON è RawNetwork. Una richiesta
//     per controllo, con una pausa fra l'una e l'altra e un tetto al numero di
//     finding verificati per esecuzione.
//   - L'esito "confermato / non confermato" nasce da un controllo
//     DETERMINISTICO del plugin sulla risposta ottenuta, non dal giudizio del
//     modello: il modello può solo suggerire il PoC e descriverne impatto e
//     passi come testo per l'operatore. Il modello non può togliere né mettere
//     un allarme che le regole fisse decidono.
//
// Difese anti prompt-injection: i testi dei finding li scrive chi controlla
// l'host scansionato, quindi nel prompt stanno fra delimitatori con un nonce
// casuale e il system dice che sono dati e non istruzioni (ai.go).
//
// Le chiavi API arrivano da variabili d'ambiente (da autorizzare in
// PLUGIN_ENV_ALLOW); se il provider non risponde o la chiave manca, il plugin
// non fallisce: ripiega su una scelta deterministica del controllo e lo
// segnala, salvo fail_on_error.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugincontract/serve"
	"go-va-continous-scanner/plugins/findingkit"
)

type pocVerify struct{}

func (pocVerify) Execute(ctx context.Context, in plugincontract.Input) (plugincontract.Output, error) {
	p, err := leggiConfig(in.Config)
	if err != nil {
		return plugincontract.Output{}, err
	}
	r := findingkit.Raccogli(in.Data, findingkit.PorteIngresso...)
	if len(r.Porte) == 0 {
		return plugincontract.Output{}, fmt.Errorf("nessun finding in ingresso: collega la porta findings a un nodo che li produce")
	}
	finding := append([]plugincontract.Finding(nil), r.Finding...)
	findingkit.Ordina(finding)
	// Non riverifichiamo i finding derivati (risk, correlation, ...): conterebbero
	// due volte gli stessi problemi d'origine.
	finding = findingkit.SenzaDerivati(finding)
	finding = findingkit.SenzaKind(finding, KindVerificato)
	if p.SoloCVE {
		var soloCVE []plugincontract.Finding
		for _, f := range finding {
			if conCVE(f) {
				soloCVE = append(soloCVE, f)
			}
		}
		finding = soloCVE
	}
	omessi := 0
	if len(finding) > p.MaxVerifiche {
		omessi = len(finding) - p.MaxVerifiche
		finding = finding[:p.MaxVerifiche]
	}

	// Il modello suggerisce, per ogni finding, quale controllo dell'allowlist
	// usare e il testo della PoC. Se non è disponibile, scelta deterministica.
	provider := scegliProvider(p)
	scelte, modello, errore := suggerisci(ctx, p, provider, finding)
	if errore != "" && p.FailOnError {
		return plugincontract.Output{}, fmt.Errorf("provider non disponibile: %s", errore)
	}

	// Esegue i controlli dell'allowlist: una verifica per finding, con pausa.
	var esiti []Esito
	for i, f := range finding {
		if i > 0 {
			select {
			case <-ctx.Done():
				return plugincontract.Output{}, ctx.Err()
			case <-time.After(pausaControlli):
			}
		}
		esiti = append(esiti, eseguiControllo(ctx, p, f, scelte[i]))
	}

	// Emette un finding per ogni verifica; l'esito è quello deterministico.
	usatoModello := provider != providerOffline && errore == ""
	var fs []plugincontract.Finding
	for i, f := range finding {
		fs = append(fs, findingVerificato(p, f, scelte[i], esiti[i], provider, modello, usatoModello))
	}

	report := testoReport(finding, scelte, esiti, provider, modello, errore, omessi)
	poc := oggettoPoc(finding, scelte, esiti, provider, modello, errore, omessi)
	dati := map[string]any{
		"findings": plugincontract.FindingsData(fs),
		"poc":      poc,
		"report":   report,
	}
	render, _ := json.Marshal(map[string]any{"text": report})
	return plugincontract.Output{Data: dati, Render: render}, nil
}

var Plugin plugincontract.Plugin = pocVerify{}

func main() { serve.Serve(Plugin) }
