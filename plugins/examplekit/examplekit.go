// Package examplekit verifica, nei test, gli esempi d'uso dichiarati nel
// manifest dei plugin inclusi (Manifest.Examples). Non è un plugin e lo
// importano solo i file _test.go.
//
// Un esempio arriva nella console con un pulsante che ne applica la config al
// nodo: una config che il plugin poi rifiuta, o una catena con un plugin che
// non esiste, sarebbe peggio di nessun esempio.
package examplekit

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"unicode/utf8"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/manifestcheck"
)

// MaxDescrizione è la lunghezza massima, in caratteri, della Description del
// manifest: la console la mostra nel selettore dei nodi.
const MaxDescrizione = 300

// MinEsempi è il numero minimo di esempi per un plugin incluso.
const MinEsempi = 2

// NomeAgente è il nome del nodo agente integrato nell'host (services/agent):
// non sta in plugins/, ma può comparire in una catena.
const NomeAgente = "agent"

// NomeSLA è il nome del nodo sla-breaches integrato nell'host
// (services/slabreach): come l'agente non è in plugins/, ma le catene degli
// esempi possono citarlo.
const NomeSLA = "sla-breaches"

// NomeEventi è il nome del nodo finding-events integrato nell'host
// (services/findingevents), che le catene degli esempi possono citare.
const NomeEventi = "finding-events"

// NomeReport è il nome del nodo findings-report integrato nell'host
// (services/findingsreport), citabile nelle catene come gli altri due.
const NomeReport = "findings-report"

// NomeMetaSync è il nome del nodo asset-meta-sync integrato nell'host
// (services/assetmetasync), citabile nelle catene come gli altri.
const NomeMetaSync = "asset-meta-sync"

// NomeApprovazione è il nome del nodo approval-gate integrato nell'host
// (services/approvals): mette il run in attesa di una decisione.
const NomeApprovazione = "approval-gate"

// NomeEvidenze è il nome del nodo evidence-pack integrato nell'host
// (services/evidencepack): il pacchetto di evidenze firmato per l'audit.
const NomeEvidenze = "evidence-pack"

// NomeGrafo è il nome del nodo exposure-graph integrato nell'host
// (services/exposuregraph): i percorsi d'attacco dall'internet ai crown jewel.
const NomeGrafo = "exposure-graph"

// nomeManifest riconosce il nome nel manifest di un plugin: la riga Name è
// seguita da Version, cosa che non succede alle porte.
var nomeManifest = regexp.MustCompile(`(?m)^\s+Name:\s+"([a-z0-9][a-z0-9-]*)",\s*\n\s+Version:`)

// Stretto decodifica raw in dst rifiutando i campi sconosciuti e i dati dopo
// l'oggetto: è la prova che l'esempio usa solo campi della config.
func Stretto(raw json.RawMessage, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if dec.More() {
		return fmt.Errorf("dati dopo l'oggetto JSON")
	}
	return nil
}

// NomiPlugin restituisce i nomi di manifest dei plugin, letti da un qualsiasi
// sorgente .go di plugins/*/ (il manifest può stare in main.go o in un file
// per dominio come manifest.go), più l'agente. La radice del modulo si trova
// risalendo fino a go.mod.
func NomiPlugin(t testing.TB) map[string]bool {
	t.Helper()
	file, err := filepath.Glob(filepath.Join(radice(t), "plugins", "*", "*.go"))
	if err != nil {
		t.Fatal(err)
	}
	nomi := map[string]bool{NomeAgente: true, NomeSLA: true, NomeEventi: true, NomeReport: true, NomeMetaSync: true, NomeApprovazione: true, NomeEvidenze: true, NomeGrafo: true}
	for _, f := range file {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range nomeManifest.FindAllSubmatch(b, -1) {
			nomi[string(m[1])] = true
		}
	}
	if len(nomi) < 20 {
		t.Fatalf("trovati solo %d nomi di plugin: la ricerca non funziona", len(nomi))
	}
	// Plugin dell'edizione commerciale citati dalle catene ma assenti qui.
	for _, n := range manifestcheck.NomiCommerciali(radice(t)) {
		nomi[n] = true
	}
	return nomi
}

// radice è la directory del modulo: si risale fino a go.mod.
func radice(t testing.TB) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		su := filepath.Dir(dir)
		if su == dir {
			t.Fatal("go.mod non trovato")
		}
		dir = su
	}
}

// Verifica controlla Description ed Examples del manifest: numero di esempi,
// titolo e descrizione presenti, config entro MaxExampleBytes e accettata da
// valida, catena fatta di plugin esistenti che comprende il plugin stesso;
// e che esista la scheda docs/plugins/<nome>.md.
//
// valida riceve la config dell'esempio e deve fare ciò che fa il plugin al
// momento dell'esecuzione: decodifica stretta (Stretto) e validazione.
func Verifica(t *testing.T, m plugincontract.Manifest, valida func(raw json.RawMessage) error) {
	t.Helper()
	if n := utf8.RuneCountInString(m.Description); n == 0 || n > MaxDescrizione {
		t.Errorf("%s: description di %d caratteri (1-%d)", m.Name, n, MaxDescrizione)
	}
	// La console mostra la scheda del plugin: <nome>.md (repo privato) oppure le
	// varianti localizzate <nome>.en.md/.it.md del sito docs bilingue open-core.
	schedaOk := false
	for _, suf := range []string{".md", ".en.md", ".it.md"} {
		if _, err := os.Stat(filepath.Join(radice(t), "docs", "plugins", m.Name+suf)); err == nil {
			schedaOk = true
			break
		}
	}
	if !schedaOk {
		t.Errorf("%s: scheda mancante: docs/plugins/%s.md", m.Name, m.Name)
	}
	if n := len(m.Examples); n < MinEsempi || n > plugincontract.MaxExamples {
		t.Fatalf("%s: %d esempi (%d-%d)", m.Name, n, MinEsempi, plugincontract.MaxExamples)
	}
	nomi := NomiPlugin(t)
	titoli := map[string]bool{}
	for i, e := range m.Examples {
		e := e
		t.Run(fmt.Sprintf("%d %s", i, e.Title), func(t *testing.T) {
			if e.Title == "" || e.Description == "" {
				t.Error("titolo o descrizione mancanti")
			}
			if titoli[e.Title] {
				t.Errorf("titolo %q ripetuto", e.Title)
			}
			titoli[e.Title] = true
			b, err := json.Marshal(e)
			if err != nil {
				t.Fatal(err)
			}
			if len(b) > plugincontract.MaxExampleBytes {
				t.Errorf("esempio di %d byte, oltre %d", len(b), plugincontract.MaxExampleBytes)
			}
			var oggetto map[string]any
			if err := json.Unmarshal(e.Config, &oggetto); err != nil {
				t.Fatalf("config non è un oggetto JSON: %v", err)
			}
			if err := valida(e.Config); err != nil {
				t.Errorf("config rifiutata: %v", err)
			}
			if len(e.Chain) < 2 {
				t.Errorf("catena di %d nodi: serve almeno il plugin e un vicino", len(e.Chain))
			}
			presente := false
			for _, n := range e.Chain {
				if !nomi[n] {
					t.Errorf("catena: %q non è il nome di un plugin", n)
				}
				presente = presente || n == m.Name
			}
			if !presente {
				t.Errorf("catena %v senza %s", e.Chain, m.Name)
			}
		})
	}
}
