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

// --- Rust, PHP, Ruby --------------------------------------------------------------

func leggiCargo(b []byte) ([]Dipendenza, error) {
	var lock struct {
		Pacchetti []struct {
			Nome     string `toml:"name"`
			Versione string `toml:"version"`
			Sorgente string `toml:"source"`
		} `toml:"package"`
	}
	if err := toml.Unmarshal(b, &lock); err != nil {
		return nil, fmt.Errorf("Cargo.lock non interpretabile: %v", err)
	}
	var out []Dipendenza
	for _, p := range lock.Pacchetti {
		if p.Sorgente == "" {
			// Un crate del workspace: codice proprio, non un pacchetto.
			continue
		}
		d := Dipendenza{Nome: p.Nome, Versione: p.Versione}
		if !strings.HasPrefix(p.Sorgente, "registry+https://github.com/rust-lang/crates.io-index") &&
			!strings.HasPrefix(p.Sorgente, "sparse+https://index.crates.io/") {
			d.NonRisolta = "sorgente diversa da crates.io"
		}
		out = append(out, d)
	}
	return out, nil
}

var versioneV = regexp.MustCompile(`^v[0-9]`)

func leggiComposer(b []byte) ([]Dipendenza, error) {
	var lock struct {
		Pacchetti []struct {
			Nome     string `json:"name"`
			Versione string `json:"version"`
		} `json:"packages"`
		Dev []struct {
			Nome     string `json:"name"`
			Versione string `json:"version"`
		} `json:"packages-dev"`
	}
	if err := json.Unmarshal(b, &lock); err != nil {
		return nil, fmt.Errorf("composer.lock non interpretabile: %v", err)
	}
	var out []Dipendenza
	aggiungi := func(nome, ver string, dev bool) {
		if versioneV.MatchString(ver) {
			ver = ver[1:]
		}
		d := Dipendenza{Nome: strings.ToLower(nome), Versione: ver, Dev: dev}
		if strings.HasPrefix(ver, "dev-") || strings.HasSuffix(ver, "-dev") {
			d.NonRisolta = "ramo di sviluppo, non una versione"
		}
		out = append(out, d)
	}
	for _, p := range lock.Pacchetti {
		aggiungi(p.Nome, p.Versione, false)
	}
	for _, p := range lock.Dev {
		aggiungi(p.Nome, p.Versione, true)
	}
	return out, nil
}

var (
	specGem       = regexp.MustCompile(`^    ([A-Za-z0-9][A-Za-z0-9._-]*) \(([^)]+)\)$`)
	piattaformaGm = regexp.MustCompile(`-(x86|x64|arm|aarch|universal|java|mingw|mswin|darwin|linux|musl)`)
)

func leggiGemfile(b []byte) ([]Dipendenza, error) {
	var out []Dipendenza
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	sezione, specs := "", false
	for sc.Scan() {
		r := strings.TrimRight(sc.Text(), " \r")
		if r == "" {
			sezione, specs = "", false
			continue
		}
		if !strings.HasPrefix(r, " ") {
			sezione, specs = r, false
			continue
		}
		if strings.TrimSpace(r) == "specs:" {
			specs = true
			continue
		}
		// Solo la sezione GEM (il registry): GIT e PATH sono sorgenti
		// proprie, senza advisory.
		if sezione != "GEM" || !specs {
			continue
		}
		m := specGem.FindStringSubmatch(r)
		if m == nil {
			continue
		}
		v := m[2]
		if i := piattaformaGm.FindStringIndex(v); i != nil {
			v = v[:i[0]]
		}
		out = append(out, Dipendenza{Nome: m[1], Versione: v})
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("Gemfile.lock non interpretabile: %v", err)
	}
	return out, nil
}
