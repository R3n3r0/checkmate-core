package main

import (
	"encoding/json"

	"go-va-continous-scanner/plugincontract"
)

func (lockfileInventory) Manifest() plugincontract.Manifest {
	return plugincontract.Manifest{
		Name:        "lockfile-inventory",
		Version:     versione,
		APIVersion:  plugincontract.APIVersion,
		Category:    plugincontract.CategoryInventory,
		Description: "Legge lockfile e manifest di 12 formati (npm, yarn, pnpm, go.mod, requirements, poetry, Pipfile, Cargo, composer, Gemfile, pom, NuGet) da URL, da una directory montata o dalla config, e ne ricava i pacchetti con ecosistema OSV e purl per osv-lookup. Origine indicata per pacchetto; nessun finding.",
		ConfigSchema: json.RawMessage(`{
  "type":"object",
  "properties":{
    "urls":{"type":"array","items":{"type":"string"},"title":"URL dei lockfile","description":"https, es. la URL raw di package-lock.json in un repository. Anche dal nodo a monte"},
    "mount_dir":{"type":"string","title":"Directory montata","description":"Percorso assoluto nel rootfs del plugin, es. /scan/app"},
    "paths":{"type":"array","items":{"type":"string"},"title":"File nella directory montata","description":"Relativi a mount_dir, es. backend/go.mod"},
    "text":{"type":"string","format":"textarea","title":"Lockfile (testo)","description":"Al massimo 2 MiB. Serve filename o format"},
    "filename":{"type":"string","title":"Nome del file del testo","description":"es. poetry.lock: dice il formato"},
    "format":{"type":"string","title":"Formato","enum":["auto","package-lock","yarn","pnpm","go.mod","requirements","poetry","pipfile","cargo","composer","gemfile","pom","nuget","packages-config"],"default":"auto"},
    "asset":{"type":"string","title":"Applicazione","description":"Asset dei finding di osv-lookup. Vuoto = dalla URL (github.com/<owner>/<repo> o l'origine del sito)"},
    "origin":{"type":"string","title":"Origine","enum":["auto","production","repo","mount"],"default":"auto"},
    "include_dev":{"type":"boolean","title":"Includi le dipendenze di sviluppo","default":true},
    "max_files":{"type":"integer","title":"Massimo file","default":20,"minimum":1,"maximum":100},
    "max_file_bytes":{"type":"integer","title":"Massimo byte per file","default":8388608,"minimum":1,"maximum":33554432},
    "max_packages":{"type":"integer","title":"Massimo pacchetti","default":5000,"minimum":1,"maximum":10000,"description":"Oltre il tetto il nodo fallisce invece di passare un inventario troncato"},
    "allow_insecure_http":{"type":"boolean","title":"Permetti http (solo laboratorio)","default":false},
    "timeout_ms":{"type":"integer","title":"Timeout (ms)","default":120000,"minimum":1,"maximum":120000}
  }
}`),
		Inputs: []plugincontract.Port{
			{Name: "files", Type: plugincontract.TypeAny, Description: "URL, liste di URL, oggetti {url}, {path}, {content, filename}, finding http-exposure o il corpo JSON di un lockfile dal nodo http. Facoltativa se i file sono in configurazione"},
		},
		Outputs: []plugincontract.Port{
			{Name: "packages", Type: "inventory", Description: "Asset e pacchetti con nome, versione, ecosistema, purl, file e origine: l'ingresso di osv-lookup"},
			{Name: "summary", Type: plugincontract.TypeAny, Description: "File letti con formato e conteggi, dipendenze non risolte, avvisi"},
		},
		UI: plugincontract.ResultUI{Type: "table", Columns: []string{"ecosystem", "name", "version", "origin", "file", "dev"}},
		Examples: []plugincontract.Example{
			{
				Title:       "Dipendenze di un repository dalle URL raw",
				Description: "Il package-lock.json e il go.mod di un repository su GitHub, letti dalla URL raw: l'asset diventa github.com/example-org/shop e l'origine repo. osv-lookup cerca le vulnerabilità di ogni pacchetto e vuln-priority-intel decide la priorità SSVC.",
				Config:      json.RawMessage(`{"urls":["https://raw.githubusercontent.com/example-org/shop/main/package-lock.json","https://raw.githubusercontent.com/example-org/shop/main/go.mod"]}`),
				Chain:       []string{"lockfile-inventory", "osv-lookup", "vuln-priority-intel", "notify"},
			},
			{
				Title:       "Lockfile esposti sul sito in produzione",
				Description: "Le URL arrivano dal nodo a monte (per esempio constant o extract dopo http-exposure): un composer.lock servito dal sito dice quali versioni girano davvero in produzione. Solo dipendenze di runtime, senza quelle di sviluppo.",
				Config:      json.RawMessage(`{"origin":"production","include_dev":false,"max_files":10}`),
				Chain:       []string{"http-exposure", "extract", "lockfile-inventory", "osv-lookup", "kev-check", "notify"},
			},
			{
				Title:       "Sorgenti montati nel rootfs del plugin",
				Description: "La pipeline monta il checkout in /scan/app: lockfile-inventory legge il pom.xml e il poetry.lock indicati, segnala le versioni ${property} non risolte e passa il resto a osv-lookup con l'asset billing-api.",
				Config:      json.RawMessage(`{"mount_dir":"/scan/app","paths":["pom.xml","worker/poetry.lock"],"asset":"billing-api"}`),
				Chain:       []string{"lockfile-inventory", "osv-lookup", "markdown-report"},
			},
		},
		// net:public e net:private: scarica i lockfile dalle URL della config o
		// del nodo a monte, host qualsiasi.
		Effects: []plugincontract.Effect{plugincontract.EffectNetPublic, plugincontract.EffectNetPrivate},
	}
}
