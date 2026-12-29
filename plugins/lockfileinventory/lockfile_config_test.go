package main

import (
	"encoding/json"
	"go-va-continous-scanner/plugins/manifestcheck"
	"testing"
)

func TestConfigNonValida(t *testing.T) {
	for _, raw := range []string{
		`{"urls":["ftp://x/y"]}`, `{"urls":["http://x/go.mod"]}`, `{"urls":["https://u:p@x/go.mod"]}`,
		`{"paths":["go.mod"]}`, `{"mount_dir":"relativa","paths":["go.mod"]}`, `{"mount_dir":"/"}`,
		`{"format":"rpm"}`, `{"origin":"altrove"}`, `{"max_packages":20000}`, `{"max_files":0,"urls":["https://x/a","https://x/b"],"max_files":1}`,
		`{"timeout_ms":500000}`, `{"sconosciuto":true}`,
	} {
		if _, err := leggiConfig(json.RawMessage(raw)); err == nil {
			t.Errorf("%s accettata", raw)
		}
	}
}

func TestEsempiManifest(t *testing.T) {
	manifestcheck.Esempi(t, lockfileInventory{}.Manifest(), func(c config) error {
		b, err := json.Marshal(c)
		if err != nil {
			return err
		}
		_, err = leggiConfig(b)
		return err
	})
}
