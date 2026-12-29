// db-exposure verifica se database e servizi di infrastruttura di un host
// accettano richieste senza autenticazione: Redis, Memcached,
// Elasticsearch/OpenSearch, MongoDB, CouchDB, etcd, l'API di Docker e il
// kubelet di Kubernetes.
//
// Ogni sonda manda solo comandi di lettura innocui (PING, INFO, stats, GET /,
// hello, listDatabases con nameOnly, un conteggio di chiavi di etcd) e
// implementa nel processo il minimo del protocollo che serve: nessuna
// libreria client. Nessun dato viene letto oltre a versioni, nomi e conteggi,
// nessuna scrittura viene mai tentata.
//
// Le connessioni passano da netguard: niente metadata cloud ne' link-local.
package main

import (
	"context"
	"encoding/json"
	"time"

	"go-va-continous-scanner/plugincontract"
)

const (
	kindDB = "db-exposure"

	timeoutDefault = 5 * time.Second
	timeoutSonda   = 60 * time.Second
	timeoutTotale  = 2 * time.Minute
	parallelismo   = 4

	// Tetti sulle risposte: il bersaglio non e' una controparte fidata.
	maxRiga     = 1024
	maxRighe    = 500
	maxInfo     = 64 << 10
	maxHTTP     = 1 << 20
	maxMongo    = 1 << 20
	maxNomi     = 20
	maxLungNome = 100
)

// Stati di una sonda.
const (
	statoEsposto  = "exposed"      // risponde senza autenticazione
	statoAuth     = "auth"         // il servizio c'e' e chiede di autenticarsi
	statoRilevato = "detected"     // il servizio c'e', l'accesso non e' stato verificato
	statoChiuso   = "closed"       // connessione rifiutata
	statoFiltrato = "filtered"     // nessuna risposta entro il timeout
	statoAltro    = "not-detected" // la porta risponde, ma non con questo protocollo
	statoErrore   = "error"
)

func (dbexposure) Execute(ctx context.Context, in plugincontract.Input) (plugincontract.Output, error) {
	cfg, err := leggiConfig(in.Config)
	if err != nil {
		return plugincontract.Output{}, err
	}
	sonde, err := scegliServizi(cfg)
	if err != nil {
		return plugincontract.Output{}, err
	}
	host, err := risolviHost(cfg, in.Data)
	if err != nil {
		return plugincontract.Output{}, err
	}
	timeout := timeoutDefault
	if cfg.TimeoutMs > 0 {
		timeout = time.Duration(cfg.TimeoutMs) * time.Millisecond
	}
	ctx, cancel := context.WithTimeout(ctx, timeoutTotale)
	defer cancel()

	esiti := Sonda(ctx, host, sonde, timeout)
	righe, findings, raggiungibile := Valuta(host, esiti)
	render, _ := json.Marshal(map[string]any{"rows": righe})
	servizi := make([]map[string]any, len(esiti))
	for i, e := range esiti {
		servizi[i] = e.mappa()
	}
	res := map[string]any{"host": host, "reachable": raggiungibile, "services": servizi, "findings": len(findings)}
	dati := map[string]any{"result": res}
	// Se nessuna sonda ha avuto una risposta certa (connessione stabilita o
	// rifiutata), l'host non e' stato controllato: i finding restano aperti.
	if raggiungibile {
		dati[plugincontract.FindingsPort] = plugincontract.FindingsData(findings)
	} else {
		res["error"] = "nessuna risposta dall'host: controllo non eseguito"
	}
	return plugincontract.Output{Data: dati, Render: render}, nil
}
