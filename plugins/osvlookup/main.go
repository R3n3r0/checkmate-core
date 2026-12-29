// osvlookup cerca su OSV (osv.dev) le vulnerabilita' note dei pacchetti di un
// inventario, tipicamente quello di package-inventory: una querybatch per
// trovare gli identificativi, poi /v1/vulns/{id} per i dettagli (gravita',
// versioni corrette, riferimenti), entro un tetto.
//
// OSV non richiede chiavi. Le richieste passano da netguard.
package main

import (
	"encoding/json"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugincontract/serve"
)

type osvlookup struct{}

func (osvlookup) Manifest() plugincontract.Manifest {
	return plugincontract.Manifest{
		Name:        "osv-lookup",
		Version:     "0.1.0",
		APIVersion:  plugincontract.APIVersion,
		Category:    plugincontract.CategoryScan,
		Description: "Cerca su osv.dev le vulnerabilità note dei pacchetti installati (da package-inventory) o di una lista di dipendenze con nome, versione ed ecosistema (Debian, Alpine, PyPI, npm...). Gravità dall'advisory o dal CVSS. Nessuna chiave né strumento esterno; emette finding package-vuln.",
		ConfigSchema: json.RawMessage(`{
  "type":"object",
  "properties":{
    "asset":{"type":"string","title":"Asset","description":"Host dell'inventario. Vuoto = dal dato in ingresso o hostname del processo"},
    "ecosystem":{"type":"string","title":"Ecosistema OSV","description":"Per le righe che non lo indicano, es. Debian:12, Alpine:v3.20, PyPI, npm. Vuoto = Debian per dpkg, Alpine per apk"},
    "max_packages":{"type":"integer","title":"Massimo pacchetti","default":2000,"minimum":1,"maximum":10000},
    "max_details":{"type":"integer","title":"Massimo dettagli","default":100,"minimum":1,"maximum":500,"description":"Vulnerabilita' di cui leggere gravita' e correzioni; le altre restano medium"},
    "timeout_ms":{"type":"integer","title":"Timeout (ms)","default":120000,"minimum":1,"maximum":120000}
  }
}`),
		Inputs: []plugincontract.Port{
			{Name: "packages", Type: plugincontract.TypeAny, Description: "packages di package-inventory o lista di {name, version, ecosystem}", Required: true},
		},
		Outputs: []plugincontract.Port{
			{Name: "vulns", Type: plugincontract.TypeAny, Description: "Una riga per vulnerabilita' e pacchetto"},
			{Name: "summary", Type: plugincontract.TypeAny, Description: "Pacchetti interrogati, saltati e avvisi"},
			{Name: plugincontract.FindingsPort, Type: plugincontract.TypeFindings, Description: "Una vulnerabilita' per pacchetto"},
		},
		UI: plugincontract.ResultUI{
			Type:    "table",
			Columns: []string{"ecosystem", "name", "version", "id", "severity", "fixed", "summary"},
		},
		Examples: []plugincontract.Example{
			{
				Title:       "Pacchetti vulnerabili di un server Debian 12",
				Description: "Dopo package-inventory: indicare la release (Debian:12) rende il confronto preciso, e asset dà un nome all'host nei finding. Nella tabella vedi una riga per vulnerabilità e pacchetto, con la versione che la corregge.",
				Config:      json.RawMessage(`{"asset":"web01.example.com","ecosystem":"Debian:12"}`),
				Chain:       []string{"package-inventory", "osv-lookup", "kev-check", "epss-score", "markdown-report"},
			},
			{
				Title:       "Server Alpine con molti pacchetti",
				Description: "Per un'immagine Alpine grande: alza i tetti sui pacchetti interrogati e sui dettagli letti, così più vulnerabilità hanno la gravità vera invece di medium. Gli avvisi nel summary dicono se un tetto è stato raggiunto.",
				Config:      json.RawMessage(`{"asset":"192.0.2.30","ecosystem":"Alpine:v3.20","max_packages":5000,"max_details":300}`),
				Chain:       []string{"package-inventory", "osv-lookup", "finding-filter", "notify"},
			},
			{
				Title:       "Dipendenze di un progetto da un CSV",
				Description: "Un csv in modo table con colonne name, version ed ecosystem (es. PyPI, npm, Go) manda l'elenco intero in un colpo: osv-lookup controlla le dipendenze di un'applicazione senza installarla.",
				Config:      json.RawMessage(`{"asset":"app.example.com","max_details":200}`),
				Chain:       []string{"csv", "osv-lookup", "markdown-report"},
			},
		},
		// net:public: interroga solo api.osv.dev (o la URL che l'operatore mette
		// in OSV_LOOKUP_API_URL), senza chiave.
		Effects: []plugincontract.Effect{plugincontract.EffectNetPublic},
	}
}

func main() { serve.Serve(osvlookup{}) }
