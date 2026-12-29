package lockfilekit

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
)

// --- npm, yarn, pnpm -----------------------------------------------------------

// versioneNpmUsabile scarta i riferimenti che non sono versioni del registry.
func versioneNpmUsabile(v string) bool {
	if v == "" {
		return false
	}
	for _, p := range []string{"file:", "link:", "git", "http:", "https:", "workspace:", "portal:", "npm:", "github:"} {
		if strings.HasPrefix(v, p) {
			return false
		}
	}
	return true
}

func leggiNpm(b []byte) ([]Dipendenza, error) {
	var lock struct {
		Versione  int `json:"lockfileVersion"`
		Pacchetti map[string]struct {
			Nome     string `json:"name"`
			Versione string `json:"version"`
			Dev      bool   `json:"dev"`
			Link     bool   `json:"link"`
		} `json:"packages"`
		Dipendenze map[string]json.RawMessage `json:"dependencies"`
	}
	if err := json.Unmarshal(b, &lock); err != nil {
		return nil, fmt.Errorf("package-lock.json non interpretabile: %v", err)
	}
	var out []Dipendenza
	if len(lock.Pacchetti) > 0 {
		for p, v := range lock.Pacchetti {
			if p == "" || v.Link {
				continue
			}
			nome := v.Nome
			if i := strings.LastIndex(p, "node_modules/"); i >= 0 && nome == "" {
				nome = p[i+len("node_modules/"):]
			}
			if nome == "" {
				// Un pacchetto del workspace (packages/<nome>): codice proprio.
				continue
			}
			d := Dipendenza{Nome: nome, Versione: v.Versione, Dev: v.Dev}
			if !versioneNpmUsabile(v.Versione) {
				d.NonRisolta = "versione non dal registry npm"
			}
			out = append(out, d)
		}
		return out, nil
	}
	// lockfileVersion 1: albero dependencies annidato.
	var visita func(m map[string]json.RawMessage, prof int) error
	visita = func(m map[string]json.RawMessage, prof int) error {
		if prof > 64 {
			return fmt.Errorf("package-lock.json annidato oltre 64 livelli")
		}
		for nome, raw := range m {
			var v struct {
				Versione   string                     `json:"version"`
				Dev        bool                       `json:"dev"`
				Dipendenze map[string]json.RawMessage `json:"dependencies"`
			}
			if json.Unmarshal(raw, &v) != nil {
				continue
			}
			d := Dipendenza{Nome: nome, Versione: v.Versione, Dev: v.Dev}
			if !versioneNpmUsabile(v.Versione) {
				d.NonRisolta = "versione non dal registry npm"
			}
			out = append(out, d)
			if err := visita(v.Dipendenze, prof+1); err != nil {
				return err
			}
		}
		return nil
	}
	if err := visita(lock.Dipendenze, 0); err != nil {
		return nil, err
	}
	return out, nil
}

// nomeDaSpec ricava il nome da una specifica "nome@intervallo" di yarn, con
// i pacchetti con scope (@scope/nome@^1.0) e i protocolli di yarn 2+
// (nome@npm:^1.0).
func nomeDaSpec(spec string) string {
	spec = strings.Trim(strings.TrimSpace(spec), `"`)
	i := strings.LastIndex(spec, "@")
	if strings.HasPrefix(spec, "@") {
		i = strings.Index(spec[1:], "@")
		if i >= 0 {
			i++
		}
	}
	if i <= 0 {
		return spec
	}
	return spec[:i]
}

func leggiYarn(b []byte) ([]Dipendenza, error) {
	var out []Dipendenza
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	nome, locale := "", false
	for sc.Scan() {
		r := sc.Text()
		if strings.TrimSpace(r) == "" || strings.HasPrefix(strings.TrimSpace(r), "#") {
			continue
		}
		if !strings.HasPrefix(r, " ") {
			// Intestazione di un blocco: una o piu' specifiche separate da
			// virgole, terminate da ":".
			intest := strings.TrimSuffix(strings.TrimSpace(r), ":")
			prima := strings.Split(intest, ",")[0]
			nome = nomeDaSpec(prima)
			locale = strings.Contains(intest, "@workspace:") || strings.Contains(intest, "@link:") ||
				strings.Contains(intest, "@portal:") || strings.Contains(intest, "@file:")
			if nome == "__metadata" {
				nome = ""
			}
			continue
		}
		t := strings.TrimSpace(r)
		if nome == "" || !(strings.HasPrefix(t, "version ") || strings.HasPrefix(t, "version:")) {
			continue
		}
		v := strings.Trim(strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(t, "version:"), "version ")), `"`)
		d := Dipendenza{Nome: nome, Versione: v}
		if locale || strings.HasPrefix(v, "0.0.0-use.local") {
			d.NonRisolta = "pacchetto locale del workspace"
		}
		out = append(out, d)
		nome = ""
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("yarn.lock non interpretabile: %v", err)
	}
	return out, nil
}
