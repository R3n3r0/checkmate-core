// Package manifestcheck contiene le verifiche condivise dai test dei plugin
// sugli esempi d'uso del manifest (Examples). Non è un plugin, e va importato
// solo dai file _test.go.
//
// Un esempio finisce nella console con un bottone che ne applica la config al
// nodo: una config che il plugin poi rifiuta, o un workflow che nomina un
// plugin inesistente, sarebbe peggio di nessun esempio. Queste verifiche lo
// impediscono a ogni go test.
package manifestcheck

import (
	"strings"
	"testing"
	"unicode/utf8"

	"go-va-continous-scanner/plugincontract"
)

// MaxDescrizione è il tetto, in caratteri, alla Description del manifest:
// è la riga mostrata nel selettore dei nodi, deve restare breve.
const MaxDescrizione = 300

// MinEsempi è il numero minimo di esempi richiesto ai plugin inclusi.
const MinEsempi = 2

// Esempi verifica gli Examples del manifest m:
//
//   - sono tra MinEsempi e plugincontract.MaxExamples;
//   - ognuno ha titolo e descrizione, e titoli diversi tra loro;
//   - la config è un oggetto JSON entro plugincontract.MaxExampleBytes, che si
//     decodifica in T rifiutando i campi sconosciuti e, se valida non è nil,
//     supera la validazione del plugin;
//   - la Chain contiene il plugin stesso e solo nomi di manifest esistenti;
//   - la scheda docs/plugins/<Name>.md esiste e cita ogni esempio per titolo.
//
// Verifica anche che la Description non sia vuota né troppo lunga.
func Esempi[T any](t *testing.T, m plugincontract.Manifest, valida func(T) error) {
	t.Helper()

	if strings.TrimSpace(m.Description) == "" {
		t.Errorf("%s: Description vuota", m.Name)
	}
	if n := utf8.RuneCountInString(m.Description); n > MaxDescrizione {
		t.Errorf("%s: Description di %d caratteri, massimo %d", m.Name, n, MaxDescrizione)
	}

	if len(m.Examples) < MinEsempi || len(m.Examples) > plugincontract.MaxExamples {
		t.Fatalf("%s: %d esempi, attesi da %d a %d", m.Name, len(m.Examples), MinEsempi, plugincontract.MaxExamples)
	}

	nomi := NomiPlugin(t)
	scheda := leggiScheda(t, m.Name)
	titoli := map[string]bool{}
	for i, ex := range m.Examples {
		dove := m.Name + ": esempio " + ex.Title
		if strings.TrimSpace(ex.Title) == "" {
			t.Errorf("%s: esempio %d senza titolo", m.Name, i)
			dove = m.Name + ": esempio senza titolo"
		}
		if titoli[ex.Title] {
			t.Errorf("%s: titolo ripetuto", dove)
		}
		titoli[ex.Title] = true
		if strings.TrimSpace(ex.Description) == "" {
			t.Errorf("%s: descrizione vuota", dove)
		}

		if len(ex.Config) > plugincontract.MaxExampleBytes {
			t.Errorf("%s: config di %d byte, massimo %d", dove, len(ex.Config), plugincontract.MaxExampleBytes)
		}
		if cfg, err := Decodifica[T](ex.Config); err != nil {
			t.Errorf("%s: config non decodificabile: %v", dove, err)
		} else if valida != nil {
			if err := valida(cfg); err != nil {
				t.Errorf("%s: config rifiutata dal plugin: %v", dove, err)
			}
		}

		if len(ex.Chain) == 0 {
			t.Errorf("%s: chain vuota", dove)
		}
		dentro := false
		for _, n := range ex.Chain {
			if n == m.Name {
				dentro = true
			}
			if !nomi[n] {
				t.Errorf("%s: la chain nomina %q, che non è un plugin", dove, n)
			}
		}
		if len(ex.Chain) > 0 && !dentro {
			t.Errorf("%s: la chain non contiene %s", dove, m.Name)
		}

		if scheda != "" && ex.Title != "" && !strings.Contains(scheda, ex.Title) {
			t.Errorf("%s: la scheda docs/plugins/%s.md non cita l'esempio", dove, m.Name)
		}
	}
}
