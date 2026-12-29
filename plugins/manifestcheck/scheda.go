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

func leggiScheda(t *testing.T, nome string) string {
	t.Helper()
	radice, err := radiceRepo()
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(radice, "docs", "plugins", nome+".md"))
	if err != nil {
		t.Errorf("%s: scheda mancante: %v", nome, err)
		return ""
	}
	return string(b)
}
