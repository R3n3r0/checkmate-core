// ftp-check interroga un server FTP: legge il banner, verifica se accetta il
// login anonimo (USER anonymous, PASS un indirizzo configurabile) e se supporta
// AUTH TLS (FTPS esplicito, RFC 4217).
//
// Con il login anonimo riuscito il plugin fa solo PWD e un LIST della cartella
// iniziale, letto per al massimo 50 voci. Nessun download, nessuna scrittura,
// nessun cambio di cartella: RETR, STOR, DELE, MKD e simili non vengono mai
// mandati.
//
// Ogni connessione, anche quella dati del LIST, passa da netguard. La porta
// dati si apre verso l'indirizzo della connessione di controllo, non verso
// quello indicato dal server in PASV: un server ostile non puo' dirottare la
// connessione altrove (FTP bounce).
package main

import (
	"context"
	"encoding/json"
	"time"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugincontract/serve"
)

type ftpcheck struct{}

func (ftpcheck) Manifest() plugincontract.Manifest {
	return plugincontract.Manifest{
		Name:        "ftp-check",
		Version:     "0.1.0",
		APIVersion:  plugincontract.APIVersion,
		Category:    plugincontract.CategoryScan,
		Description: "Controlla un server FTP: legge il banner, prova il login anonimo (al più elenca la cartella iniziale, mai download né scritture) e verifica se offre la cifratura con AUTH TLS. Non richiede strumenti esterni; emette finding ftp (banner, anonymous-login, cleartext-only).",
		// net:public e net:private: si collega all'host FTP della config o
		// dell'ingresso; intrusive: prova il login anonimo e fa un LIST.
		Effects: []plugincontract.Effect{plugincontract.EffectNetPublic, plugincontract.EffectNetPrivate, plugincontract.EffectIntrusive},
		ConfigSchema: json.RawMessage(`{
  "type":"object",
  "properties":{
    "host":{"type":"string","title":"Host","description":"IP o hostname. Vuoto = preso dal nodo a monte"},
    "host_path":{"type":"string","title":"Host dal dato","description":"Campo da cui leggerlo se in ingresso arriva un oggetto, es. host"},
    "port":{"type":"integer","title":"Porta","default":21,"minimum":1,"maximum":65535},
    "timeout_ms":{"type":"integer","title":"Timeout (ms)","default":15000,"minimum":1,"maximum":120000},
    "anonymous_password":{"type":"string","title":"Password anonima","default":"checkmate@example.com","description":"Indirizzo mandato con PASS dopo USER anonymous"},
    "skip_list":{"type":"boolean","title":"Salta PWD e LIST","default":false,"description":"Con il login anonimo riuscito non elenca la cartella iniziale"}
  }
}`),
		Inputs: []plugincontract.Port{
			{Name: "host", Type: plugincontract.TypeAny, Description: "Host da verificare (stringa o oggetto, vedi host_path)"},
		},
		Outputs: []plugincontract.Port{
			{Name: "result", Type: "ftpresult", Description: "Banner, funzionalita', esito del login anonimo, cartella e voci elencate, AUTH TLS"},
			{Name: plugincontract.FindingsPort, Type: plugincontract.TypeFindings, Description: "Finding ftp: banner, anonymous-login, cleartext-only"},
		},
		UI: plugincontract.ResultUI{Type: "table", Columns: []string{"check", "value", "severity"}},
		Examples: []plugincontract.Example{
			{
				Title:       "Login anonimo su un server FTP",
				Description: "Controllo periodico di un server FTP sulla porta 21: se accetta l'utente anonymous il finding è high e nel risultato vedi la cartella iniziale e fino a 50 voci elencate; senza AUTH TLS arriva anche cleartext-only (medium).",
				Config:      json.RawMessage(`{"host":"ftp.example.com"}`),
				Chain:       []string{"ftp-check", "finding-filter", "notify"},
			},
			{
				Title:       "FTP su porta alternativa, senza elencare i file",
				Description: "Per un server su una porta diversa dalla 21 quando non vuoi che il plugin elenchi la cartella, nemmeno se il login anonimo riesce: il finding anonymous-login arriva lo stesso, senza nomi di file.",
				Config:      json.RawMessage(`{"host":"192.0.2.40","port":2121,"skip_list":true}`),
				Chain:       []string{"ftp-check", "risk-score", "remediation-advisor"},
			},
			{
				Title:       "Server FTP di un elenco",
				Description: "Un csv con colonna host manda i server uno alla volta; anonymous_password è l'indirizzo che compare nei log del server, utile per farsi riconoscere. collect raccoglie i finding di tutti per un report unico.",
				Config:      json.RawMessage(`{"host_path":"host","timeout_ms":10000,"anonymous_password":"security@example.com"}`),
				Chain:       []string{"csv", "ftp-check", "collect", "markdown-report"},
			},
		},
	}
}

func (ftpcheck) Execute(ctx context.Context, in plugincontract.Input) (plugincontract.Output, error) {
	cfg, err := leggiConfig(in.Config)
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
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	ris, err := Ispeziona(ctx, host, cfg.Porta, cfg.PasswordAnonima, !cfg.SaltaLista)
	if err != nil {
		return plugincontract.Output{}, err
	}
	righe, fs := Valuta(host, cfg.Porta, ris)
	render, _ := json.Marshal(map[string]any{"rows": righe})
	dati := map[string]any{"result": ris.mappa(host, cfg.Porta)}
	// Senza esito certo sul login anonimo o su AUTH TLS una lista chiuderebbe
	// finding forse ancora veri: l'uscita findings resta muta.
	if ris.Completo() {
		dati[plugincontract.FindingsPort] = plugincontract.FindingsData(fs)
	}
	return plugincontract.Output{Data: dati, Render: render}, nil
}

func main() { serve.Serve(ftpcheck{}) }
