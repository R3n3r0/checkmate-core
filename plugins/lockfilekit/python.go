package lockfilekit

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"github.com/pelletier/go-toml/v2"
)

// --- Python ------------------------------------------------------------------------

var (
	nomePEP503 = regexp.MustCompile(`[-_.]+`)
	requisito  = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*(===?|~=|!=|<=|>=|<|>)?\s*([^\s;,#]*)`)
)

// nomePyPI normalizza un nome secondo PEP 503, come fa OSV.
func nomePyPI(n string) string {
	return strings.ToLower(nomePEP503.ReplaceAllString(strings.TrimSpace(n), "-"))
}

func leggiRequisiti(b []byte) ([]Dipendenza, error) {
	var out []Dipendenza
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	continua := false
	for sc.Scan() {
		r := strings.TrimSpace(sc.Text())
		prima := continua
		continua = strings.HasSuffix(r, "\\")
		if prima || r == "" || strings.HasPrefix(r, "#") || strings.HasPrefix(r, "-") {
			// Righe di continuazione (--hash), opzioni (-r, -e, --index-url).
			continue
		}
		if i := strings.Index(r, " #"); i >= 0 {
			r = strings.TrimSpace(r[:i])
		}
		if strings.Contains(r, "://") || strings.Contains(r, " @ ") {
			continue
		}
		m := requisito.FindStringSubmatch(r)
		if m == nil {
			continue
		}
		d := Dipendenza{Nome: nomePyPI(m[1]), Versione: strings.TrimSuffix(m[4], "\\")}
		if m[3] != "==" && m[3] != "===" || strings.ContainsAny(d.Versione, "*") || strings.Contains(r, ",") {
			d.NonRisolta = "versione non fissata con =="
		}
		out = append(out, d)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("requirements non interpretabile: %v", err)
	}
	return out, nil
}

func leggiPoetry(b []byte) ([]Dipendenza, error) {
	var lock struct {
		Pacchetti []struct {
			Nome      string `toml:"name"`
			Versione  string `toml:"version"`
			Categoria string `toml:"category"`
			Sorgente  struct {
				Tipo string `toml:"type"`
			} `toml:"source"`
		} `toml:"package"`
	}
	if err := toml.Unmarshal(b, &lock); err != nil {
		return nil, fmt.Errorf("poetry.lock non interpretabile: %v", err)
	}
	var out []Dipendenza
	for _, p := range lock.Pacchetti {
		d := Dipendenza{Nome: nomePyPI(p.Nome), Versione: p.Versione, Dev: p.Categoria == "dev"}
		switch p.Sorgente.Tipo {
		case "", "legacy":
		default:
			d.NonRisolta = "sorgente " + p.Sorgente.Tipo + ", non PyPI"
		}
		out = append(out, d)
	}
	return out, nil
}

func leggiPipfile(b []byte) ([]Dipendenza, error) {
	var lock map[string]json.RawMessage
	if err := json.Unmarshal(b, &lock); err != nil {
		return nil, fmt.Errorf("Pipfile.lock non interpretabile: %v", err)
	}
	var out []Dipendenza
	for _, sezione := range []string{"default", "develop"} {
		var m map[string]struct {
			Versione string `json:"version"`
		}
		if raw, ok := lock[sezione]; !ok || json.Unmarshal(raw, &m) != nil {
			continue
		}
		for nome, v := range m {
			d := Dipendenza{Nome: nomePyPI(nome), Versione: strings.TrimPrefix(v.Versione, "=="), Dev: sezione == "develop"}
			if !strings.HasPrefix(v.Versione, "==") {
				d.NonRisolta = "senza versione fissata (git, percorso o editable)"
			}
			out = append(out, d)
		}
	}
	return out, nil
}
