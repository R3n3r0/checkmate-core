package plugins

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
	"testing"

	"go-va-continous-scanner/pluginhost"
)

// contentLoader è un loader finto che legge davvero il file, così i test
// vedono quale binario viene caricato: il contenuto "rotto" non carica.
func contentLoader(loaded *[]string) Loader {
	return func(path string, rt pluginhost.Runtime, _ string) (pluginhost.Runner, error) {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		if string(data) == "rotto" {
			return nil, fmt.Errorf("binario non valido")
		}
		if loaded != nil {
			*loaded = append(*loaded, string(data))
		}
		return &fakeRunner{name: "demo", rt: rt}, nil
	}
}

func sha(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// noTempFiles verifica che nella install dir non restino temporanei di upload.
func noTempFiles(t *testing.T, dir string) {
	t.Helper()
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".upload-") {
			t.Fatalf("temporaneo di upload rimasto: %s", e.Name())
		}
	}
}
