package manifestcheck

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"testing"
)

var (
	nomiUna sync.Once
	nomi    map[string]bool
	nomiErr error
)

// minPlugin è una soglia di sicurezza: se la scansione trova meno manifest di
// così, il parsing si è rotto e la verifica delle chain non vale niente.
const minPlugin = 30

// manifestRe trova l'inizio del manifest e il primo Name che lo segue: è il
// nome del plugin, non quello di una porta (che sta più in basso, tra graffe).
var (
	manifestRe = regexp.MustCompile(`plugincontract\.Manifest\{`)
	nomeRe     = regexp.MustCompile(`(?m)^\s*Name:\s*"([a-z0-9][a-z0-9-]*)"`)
)

// fileCommerciali elenca i nomi dei plugin dell'edizione commerciale, citati
// dalle catene degli esempi ma non inclusi nell'open-core. Lo genera
// scripts/sync-open-core.sh (diff privato−open dei nomi di manifest): così la
// verifica delle chain accetta quei nomi anche dove i plugin non sono presenti.
// Nel repo privato il file non esiste, e va bene: lì i plugin ci sono tutti.
const fileCommerciali = "plugins/manifestcheck/plugin-commerciali.txt"

// NomiCommerciali legge i nomi dei plugin commerciali dal file generato dal sync
// (vuoto se il file non c'è, come nel repo privato).
func NomiCommerciali(radice string) []string {
	b, err := os.ReadFile(filepath.Join(radice, fileCommerciali))
	if err != nil {
		return nil
	}
	var out []string
	for _, riga := range strings.Split(string(b), "\n") {
		riga = strings.TrimSpace(riga)
		if riga == "" || strings.HasPrefix(riga, "#") {
			continue
		}
		out = append(out, riga)
	}
	return out
}

// NodiIntegrati sono i nodi che girano nell'host (services/agent,
// services/slabreach, services/findingevents, services/findingsreport,
// services/assetmetasync, services/evidencepack, services/exposuregraph): non stanno in plugins/, ma le catene degli esempi
// possono citarli.
var NodiIntegrati = []string{"agent", "sla-breaches", "finding-events", "findings-report", "asset-meta-sync", "approval-gate", "evidence-pack", "exposure-graph"}

// NomiPlugin restituisce i nomi dei manifest di tutti i plugin del repository,
// letti da un qualsiasi sorgente .go di plugins/*/ (il primo campo Name dopo
// "plugincontract.Manifest{"): il manifest può stare in main.go o in un file
// per dominio come manifest.go. Più i NodiIntegrati.
func NomiPlugin(t *testing.T) map[string]bool {
	t.Helper()
	nomiUna.Do(func() { nomi, nomiErr = scansiona() })
	if nomiErr != nil {
		t.Fatalf("elenco dei plugin: %v", nomiErr)
	}
	return nomi
}

func scansiona() (map[string]bool, error) {
	radice, err := radiceRepo()
	if err != nil {
		return nil, err
	}
	file, err := filepath.Glob(filepath.Join(radice, "plugins", "*", "*.go"))
	if err != nil {
		return nil, err
	}
	out := map[string]bool{}
	for _, n := range NodiIntegrati {
		out[n] = true
	}
	for _, f := range file {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		for _, loc := range manifestRe.FindAllIndex(b, -1) {
			if m := nomeRe.FindSubmatch(b[loc[1]:]); m != nil {
				out[string(m[1])] = true
			}
		}
	}
	if len(out) < minPlugin {
		trovati := make([]string, 0, len(out))
		for n := range out {
			trovati = append(trovati, n)
		}
		sort.Strings(trovati)
		return nil, errors.New("trovati solo " + strings.Join(trovati, ", "))
	}
	for _, n := range NodiIntegrati {
		out[n] = true
	}
	for _, n := range NomiCommerciali(radice) {
		out[n] = true
	}
	return out, nil
}
