package main

import (
	"errors"
	"regexp"
	"time"
)

// Tetti alle risorse di un'esecuzione. nuclei con tutti i template manda
// migliaia di richieste: i valori di default sono prudenti, i massimi
// impediscono a chi scrive il workflow di trasformarlo in un generatore di
// traffico.
const (
	rateLimitDefault   = 50
	rateLimitMassimo   = 500
	concorrenzaDefault = 10
	concorrenzaMassima = 50
	timeoutRichiestaS  = 10
	timeoutRichiestaMx = 60
	ritentativiDefault = 1
	ritentativiMassimo = 3
	timeoutDefault     = 5 * time.Minute
	// timeoutMassimo resta sotto i 10 minuti del nodo (FLOW_NODE_TIMEOUT).
	timeoutMassimo = 9 * time.Minute
	timeoutMinimo  = 10 * time.Second

	// maxStdoutNuclei e' il tetto al JSONL letto da nuclei. Con -omit-raw una
	// riga sta sotto i 10 KiB: 32 MiB sono migliaia di riscontri.
	maxStdoutNuclei = 32 << 20
	// maxStderrNuclei: di stderr serve solo la prima riga utile.
	maxStderrNuclei = 64 << 10
	// maxRiga e' la lunghezza massima di una riga JSONL.
	maxRiga = 1 << 20
	// maxRisultati e maxFinding: oltre, l'elenco non si emette come finding
	// (una lista troncata farebbe risolvere quelli rimasti fuori).
	maxRisultati = 10000
	maxFinding   = 2000

	maxVoci          = 50  // per tags, exclude_tags, severities, templates
	maxID            = 200 // per template_ids e exclude_template_ids
	maxLunghezzaURL  = 2048
	maxMatchedAt     = 10
	maxRiferimenti   = 10
	maxEstratti      = 10
	maxTestoEstratto = 200
	maxDettaglio     = 2000
	timeoutSonda     = 5 * time.Second
)

// dirTemplate e' la directory dei template dentro il rootfs. E' una variabile
// solo perche' i test la puntino a una directory temporanea.
var dirTemplate = "/usr/share/nuclei-templates"

// esclusioniFisse sono i tag che non si possono riattivare dalla config:
// fuzzing, codice locale, browser, DoS, template intrusivi, tentativi di login
// e brute force, e quelli che senza interactsh mandano payload inutili.
var esclusioniFisse = []string{
	"fuzz", "fuzzing", "dast", "code", "headless", "dos", "intrusive",
	"default-login", "brute-force", "bruteforce", "oast",
}

// protocolliEsclusi sono i tipi di template esclusi con -exclude-type: code
// esegue comandi sulla macchina dello scanner, headless apre un browser,
// javascript comprende i moduli di brute force di rete, file legge file locali.
var protocolliEsclusi = []string{"code", "headless", "javascript", "file"}

var gravitaNuclei = map[string]bool{"info": true, "low": true, "medium": true, "high": true, "critical": true, "unknown": true}

var (
	// tagValido e' l'alfabeto dei tag dei template ufficiali: minuscole, cifre,
	// trattino e trattino basso. Niente virgole: nuclei le usa da separatore.
	tagValido = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,49}$`)
	// idValido e' la forma degli id dei template (CVE-2021-41773, git-config).
	idValido = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}$`)
	// segmentoValido e' un elemento di un percorso relativo dei template.
	segmentoValido = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,99}$`)
	// etichettaDNS e' un'etichetta di un hostname.
	etichettaDNS = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)
)

// errOutputTroppoGrande segnala che nuclei ha prodotto piu' di maxStdoutNuclei.
var errOutputTroppoGrande = errors.New("output di nuclei oltre il limite")
