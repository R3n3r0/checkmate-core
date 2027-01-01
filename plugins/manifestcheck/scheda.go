package manifestcheck

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// radiceRepo risale dalla cartella corrente fino a quella con go.mod.
func radiceRepo() (string, error) {
	dir, err := os.Getwd()
	if err != nil {
		return "", err
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir, nil
		}
		su := filepath.Dir(dir)
		if su == dir {
			return "", errors.New("go.mod non trovato")
		}
		dir = su
	}
}

// leggiScheda legge la scheda docs/plugins/<nome>.md. La scheda monolingua
// <nome>.md (repo privato) è autorevole: la si restituisce e la verifica
// controlla che citi ogni esempio. Nel sito docs bilingue dell'open-core la
// scheda è invece <nome>.en.md + <nome>.it.md, traduzioni separate: basta una
// variante perché la scheda sia "presente", ma si restituisce "" così il
// controllo "cita l'esempio" (che confronta stringhe) viene saltato. Manca solo
// se non c'è nessuna variante.
func leggiScheda(t *testing.T, nome string) string {
	t.Helper()
	radice, err := radiceRepo()
	if err != nil {
		t.Fatal(err)
	}
	base := filepath.Join(radice, "docs", "plugins", nome)
	if b, err := os.ReadFile(base + ".md"); err == nil {
		return string(b)
	}
	for _, suf := range []string{".en.md", ".it.md"} {
		if _, err := os.Stat(base + suf); err == nil {
			return ""
		}
	}
	t.Errorf("%s: scheda mancante: docs/plugins/%s.md", nome, nome)
	return ""
}
