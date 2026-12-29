// reposcan (repo-scan) analizza un repository git: segreti committati, anche
// nella storia recente, con Betterleaks; SAST facoltativo con opengrep; e le
// dipendenze dei lockfile con il parser di lockfile-inventory
// (plugins/lockfilekit), da passare a osv-lookup.
//
// Il clone lo fa il plugin, in-process, con go-git: passa da netguard come
// ogni altra connessione dei plugin, con un tetto ai byte scaricati, e non
// esegue nulla del repository (go-git non ha hook, filtri ne' configurazione
// locale). La storia e' limitata a history_depth commit (clone shallow). Il
// repository non viene estratto con un checkout: il plugin legge gli oggetti
// e scrive in una cartella 0700 della sua /tmp solo i file regolari che
// analizza, l'albero di HEAD e le versioni dei file che compaiono nei commit
// precedenti. Link simbolici, submodule, file binari e oltre i tetti restano
// fuori.
//
// Betterleaks (MIT) e opengrep (LGPL-2.1) sono binari esterni nel rootfs del
// plugin e non fanno rete: Betterleaks senza --validation (mai una chiamata
// alle API dei provider con il segreto trovato), opengrep solo con regole
// locali. Le regole SAST sono quelle scritte per checkmate ed embedded qui
// (regole/checkmate.yaml) piu' quelle che l'operatore monta nel rootfs
// (sast_rules_dir): le regole del Semgrep Registry hanno una licenza (Semgrep
// Rules License v1.0) che non ne permette la distribuzione in un prodotto, e
// non sono incluse.
//
// I segreti hanno la chiave di plugins/secretmask: lo stesso segreto trovato
// da js-secrets nel bundle pubblico ha la stessa impronta, e
// finding-correlate li lega. Il segreto non lascia mai il processo.
//
// Le soppressioni scritte nel repository (.betterleaksignore,
// .gitleaksignore, .semgrepignore, commenti gitleaks:allow e nosemgrep) non
// valgono, salvo honor_suppressions: chi scrive il codice non deve poter
// spegnere da se' il controllo.
package main

import (
	"time"

	"go-va-continous-scanner/plugincontract/serve"
)

// Tetti alle risorse di una scansione.
const (
	timeoutDefault = 5 * time.Minute
	timeoutMassimo = 9 * time.Minute

	storiaDefault = 50
	storiaMassima = 1000

	scaricoDefault = 200 // MiB
	scaricoMassimo = 2048

	fileDefault = 20000
	fileMassimo = 100000

	dimFileDefault = 1024 // KiB
	dimFileMassima = 16 << 10

	maxScritti      = 1 << 30 // byte materializzati in tutto
	maxEsclusioni   = 50
	findingDefault  = 5000
	findingMassimo  = 10000
	pacchDefault    = 10000
	pacchMassimo    = 50000
	maxLockfile     = 200
	maxDettaglio    = 1000
	maxParteChiave  = 120
	maxRiferimenti  = 5
	maxRiferimento  = 512
	maxRighe        = 10
	kindSegreto     = "code-secret"
	kindSAST        = "sast"
	origineRepo     = "repo"
	maxStdout       = 64 << 20
	maxStderr       = 64 << 10
	maxRegoleOperat = 4096
)

func main() { serve.Serve(repoScan{}) }
