// lockfile-inventory legge i lockfile e i manifest delle dipendenze di 12
// formati (package-lock.json, yarn.lock, pnpm-lock.yaml, go.mod,
// requirements.txt, poetry.lock, Pipfile.lock, Cargo.lock, composer.lock,
// Gemfile.lock, pom.xml, packages.lock.json e packages.config di NuGet) e ne
// ricava l'inventario dei pacchetti con nome, versione, ecosistema OSV e
// purl, nella stessa forma di package-inventory e sbom-import: collegato a
// osv-lookup, controlla le dipendenze di un'applicazione senza installarla.
//
// I file arrivano in tre modi: scaricati da URL (un lockfile esposto in
// produzione, la URL raw di un repository) attraverso netguard; letti da una
// directory montata nel rootfs del plugin (mount_dir); oppure scritti in
// configurazione o arrivati da un nodo a monte. Ogni pacchetto porta il file
// e l'origine (production, repo, mount) da cui viene.
//
// Le versioni che non si possono interrogare (una proprieta' ${...} del pom
// non definita, un requisito non fissato con ==, un riferimento git) non
// vanno a osv-lookup: sono elencate nel summary come non risolte.
//
// Un file che non si scarica o non si interpreta fa fallire il nodo: un
// inventario parziale farebbe risolvere a osv-lookup le vulnerabilita' dei
// pacchetti mancanti. Per la stessa ragione oltre max_packages il nodo
// fallisce invece di tagliare. Non emette finding.
package main

import (
	"time"

	"go-va-continous-scanner/plugincontract/serve"
	"go-va-continous-scanner/plugins/consegna"
)

const versione = "0.1.0"

const (
	maxFileDefault      = 20
	maxFileMassimo      = 100
	maxByteDefault      = 8 << 20
	maxByteMassimo      = 32 << 20
	maxTotale           = 128 << 20
	maxPacchettiDefault = 5000
	maxPacchettiMassimo = 10000
	maxTesto            = 2 << 20
	timeoutMassimo      = 2 * time.Minute
	maxNonRisolte       = 100
	maxNome             = 256
	maxVersione         = 128
)

// Origini dei file.
const (
	origProduzione = "production"
	origRepo       = "repo"
	origMount      = "mount"
)

type config struct {
	// URLs sono i lockfile da scaricare.
	URLs consegna.Lista `json:"urls"`
	// MountDir e Paths: file letti da una directory montata nel rootfs.
	MountDir string         `json:"mount_dir"`
	Paths    consegna.Lista `json:"paths"`
	// Testo e Filename: un lockfile scritto in configurazione.
	Testo    string `json:"text"`
	Filename string `json:"filename"`
	// Format forza il formato di tutti i file; vuoto o auto = dal nome o
	// dal contenuto.
	Format string `json:"format"`
	// Asset e' l'applicazione a cui appartengono i pacchetti, l'asset dei
	// finding di osv-lookup. Vuoto = ricavato dalla URL.
	Asset string `json:"asset"`
	// Origin forza l'origine; vuoto o auto = dalla URL (repo per gli host
	// dei sorgenti, production per gli altri), mount per mount_dir, repo
	// per il testo.
	Origin       string `json:"origin"`
	IncludeDev   *bool  `json:"include_dev"`
	MaxFiles     int    `json:"max_files"`
	MaxFileBytes int    `json:"max_file_bytes"`
	MaxPackages  int    `json:"max_packages"`
	PermettiHTTP bool   `json:"allow_insecure_http"`
	TimeoutMs    int    `json:"timeout_ms"`
}

type lockfileInventory struct{}

func main() { serve.Serve(lockfileInventory{}) }
