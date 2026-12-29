// ntp-check interroga un server NTP su UDP 123 con tre richieste:
//
//   - una query client (mode 3): offset dell'orologio, stratum, riferimento;
//   - una READVAR di controllo (mode 6): se il server risponde rivela versione,
//     sistema operativo e configurazione (information disclosure, low);
//   - una MON_GETLIST (mode 7, "monlist"): se il server risponde puo' essere
//     usato per attacchi di amplificazione (CVE-2013-5211, high). Si manda una
//     sola richiesta, senza ritentativi, e la risposta si legge con un tetto
//     di pacchetti e di byte.
//
// Il socket UDP passa dal Dialer di netguard, che controlla l'indirizzo
// risolto anche per "udp".
//
// UDP non distingue un host spento da un servizio che tace: se nessuna delle
// tre richieste riceve risposta l'uscita findings resta muta (salvo
// assume_clean_on_silence), per non chiudere finding ancora veri.
package main

import (
	"context"
	"encoding/json"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugincontract/serve"
)

type ntpcheck struct{}

func (ntpcheck) Manifest() plugincontract.Manifest {
	return plugincontract.Manifest{
		Name:        "ntp-check",
		Version:     "0.1.0",
		APIVersion:  plugincontract.APIVersion,
		Category:    plugincontract.CategoryScan,
		Description: "Interroga un server NTP su UDP: scarto dell'orologio e stratum, se rivela versione e sistema a chiunque (READVAR) e se ha la monlist attiva, sfruttabile per attacchi DDoS di amplificazione. Non richiede strumenti esterni; emette finding ntp (mode6-readvar, mode7-monlist).",
		ConfigSchema: json.RawMessage(`{
  "type":"object",
  "properties":{
    "host":{"type":"string","title":"Host","description":"IP o hostname. Vuoto = preso dal nodo a monte"},
    "host_path":{"type":"string","title":"Host dal dato","description":"Campo da cui leggerlo se in ingresso arriva un oggetto, es. host"},
    "port":{"type":"integer","title":"Porta UDP","default":123,"minimum":1,"maximum":65535},
    "timeout_ms":{"type":"integer","title":"Timeout per richiesta (ms)","default":2000,"minimum":1,"maximum":5000},
    "retries":{"type":"integer","title":"Ritentativi","default":1,"minimum":0,"maximum":2,"description":"Per la query client e la READVAR. La monlist non si ritenta"},
    "skip_mode6":{"type":"boolean","title":"Salta READVAR (mode 6)","default":false},
    "skip_monlist":{"type":"boolean","title":"Salta monlist (mode 7)","default":false},
    "assume_clean_on_silence":{"type":"boolean","title":"Silenzio = nessun finding","default":false,"description":"Se il server non risponde a nulla, chiude comunque i finding aperti"}
  }
}`),
		Inputs: []plugincontract.Port{
			{Name: "host", Type: plugincontract.TypeAny, Description: "Host da verificare (stringa o oggetto, vedi host_path)"},
		},
		Outputs: []plugincontract.Port{
			{Name: "result", Type: "ntpresult", Description: "Offset, stratum, riferimento, esito di READVAR e monlist"},
			{Name: plugincontract.FindingsPort, Type: plugincontract.TypeFindings, Description: "Finding ntp: mode6-readvar, mode7-monlist"},
		},
		UI: plugincontract.ResultUI{Type: "table", Columns: []string{"check", "value", "severity"}},
		Examples: []plugincontract.Example{
			{
				Title:       "Server NTP raggiungibile da Internet",
				Description: "Le tre richieste con i valori di default su un indirizzo pubblico: monlist attiva dà un finding high (amplificatore DDoS), READVAR che risponde un finding low. Nella tabella vedi anche offset e stratum.",
				Config:      json.RawMessage(`{"host":"203.0.113.5"}`),
				Chain:       []string{"ntp-check", "finding-filter", "notify"},
			},
			{
				Title:       "Solo l'orologio, senza query di controllo",
				Description: "Manda solo la query client: utile per verificare offset e stratum di un server di cui ti fidi, senza le richieste di controllo che finiscono nei log. Non produce finding mode6 o mode7.",
				Config:      json.RawMessage(`{"host":"ntp.example.com","skip_mode6":true,"skip_monlist":true}`),
				Chain:       []string{"ntp-check", "markdown-report"},
			},
			{
				Title:       "Amplificatori NTP in un elenco di indirizzi",
				Description: "Un csv con colonna ip manda gli indirizzi uno alla volta; timeout breve e nessun ritentativo tengono rapido il giro sugli indirizzi che tacciono. collect raccoglie i finding per un report unico.",
				Config:      json.RawMessage(`{"host_path":"ip","timeout_ms":1500,"retries":0}`),
				Chain:       []string{"csv", "ntp-check", "collect", "markdown-report"},
			},
			{
				Title:       "Server NTP interno che deve smettere di rispondere",
				Description: "Dopo aver chiuso mode 6 e 7 con restrict noquery il server può tacere del tutto verso lo scanner: con assume_clean_on_silence il silenzio chiude i finding aperti. Da usare solo se l'host è sicuramente acceso.",
				Config:      json.RawMessage(`{"host":"198.51.100.123","retries":2,"assume_clean_on_silence":true}`),
				Chain:       []string{"ntp-check", "risk-score", "markdown-report"},
			},
		},
		// net:public e net:private: interroga su UDP 123 l'host della config;
		// intrusive per le richieste mode 6 e mode 7 (monlist), che sondano
		// la configurazione e l'amplificazione oltre la normale query.
		Effects: []plugincontract.Effect{plugincontract.EffectNetPublic, plugincontract.EffectNetPrivate, plugincontract.EffectIntrusive},
	}
}

func (ntpcheck) Execute(ctx context.Context, in plugincontract.Input) (plugincontract.Output, error) {
	cfg, o, err := leggiConfig(in.Config)
	if err != nil {
		return plugincontract.Output{}, err
	}
	if o.Host, err = risolviHost(cfg, in.Data); err != nil {
		return plugincontract.Output{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, durataMassima)
	defer cancel()

	ris, err := Interroga(ctx, o)
	if err != nil {
		return plugincontract.Output{}, err
	}
	righe, fs := Valuta(o, ris)
	render, _ := json.Marshal(map[string]any{"rows": righe})
	dati := map[string]any{"result": ris.mappa(o)}
	if ris.Risposto() || ris.Rifiutato || cfg.SilenzioPulito {
		dati[plugincontract.FindingsPort] = plugincontract.FindingsData(fs)
	}
	return plugincontract.Output{Data: dati, Render: render}, nil
}

func main() { serve.Serve(ntpcheck{}) }
