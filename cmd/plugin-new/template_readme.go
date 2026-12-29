package main

var readmeTmpl = mustTemplate("README.md", "# `[[.Name]]`\n\n"+
	"TODO: cosa controlla questo plugin, in due righe.\n\n"+
	"Categoria `[[.Category]]`, generato con `cmd/plugin-new`. La guida per chi\n"+
	"scrive plugin è in `docs/plugin-dev/`.\n\n"+
	"## Configurazione\n\n"+
	"| Campo | Tipo | Default | Significato |\n"+
	"|---|---|---|---|\n"+
	"| `target` | string | — | IP o hostname. Vuoto = preso dalla porta `target` |\n"+
	"| `timeout_ms` | integer | 5000 | Durata massima dell'esecuzione, al massimo 60000 |\n\n"+
	"## Porte\n\n"+
	"| Porta | Direzione | Tipo | Contenuto |\n"+
	"|---|---|---|---|\n"+
	"| `target` | ingresso | `any` | Bersaglio, se non è in configurazione |\n"+
	"| `result` | uscita | `any` | `{target, status, detail}` |\n"+
	"[[if .Findings]]| `findings` | uscita | `findings` | Lista di finding (`plugincontract.Finding`) |\n[[end]]"+
	"\n## Sviluppo\n\n"+
	"```sh\n"+
	"go test ./[[.Dir]]\n"+
	"CGO_ENABLED=0 go build -o plugins/bin/[[.BinName]] ./[[.Dir]]\n"+
	"make run          # il seed di sviluppo carica plugins/bin: il plugin è [[.Name]]@subprocess\n"+
	"```\n\n"+
	"Prova diretta, con l'host avviato:\n\n"+
	"```sh\n"+
	"curl -s -H 'Content-Type: application/json' http://localhost:8080/api/plugins/execute \\\n"+
	"     -d '{\"id\":\"[[.Name]]@subprocess\",\"config\":{\"target\":\"127.0.0.1\"}}'\n"+
	"```\n\n"+
	"## Installazione su un altro host\n\n"+
	"```sh\n"+
	"CGO_ENABLED=0 go build -trimpath -o [[.BinName]] ./[[.Dir]]\n"+
	"curl -H \"Authorization: Bearer $ADMIN_TOKEN\" \\\n"+
	"     -F file=@[[.BinName]] -F runtime=subprocess -F trust=untrusted -F rootfs=base \\\n"+
	"     http://localhost:8080/api/plugins/install\n"+
	"```\n\n"+
	"Il rootfs `base` si prepara una volta con `make rootfs NAME=base`. Dettagli in\n"+
	"`docs/plugin-dev/07-packaging.md`.\n")
