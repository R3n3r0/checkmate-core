package main

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strings"

	"go-va-continous-scanner/plugins/xform"
)

// Pacchetto e' una riga dell'inventario.
type Pacchetto struct {
	Asset      string
	Nome       string
	Versione   string
	Ecosistema string
}

var (
	ecosistemaValido = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9.:_ -]{0,63}$`)
	idValido         = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
)

// ecosistemiGestore traduce il gestore di package-inventory nell'ecosistema
// OSV. Senza release ("Debian" invece di "Debian:12") OSV confronta con tutte
// le release: meglio indicarla con ecosystem.
var ecosistemiGestore = map[string]string{"dpkg": "Debian", "apk": "Alpine"}

// Raccogli estrae i pacchetti dal dato in ingresso.
func Raccogli(cfg config, dati map[string]any) ([]Pacchetto, []string, error) {
	v, ok := xform.SoloValore(dati, "packages")
	if !ok || v == nil {
		return nil, nil, fmt.Errorf("nessun inventario in ingresso: collega package-inventory o una lista di pacchetti")
	}
	// Passaggio da JSON: nel runtime .so arrivano i tipi Go del plugin a monte.
	var generico any
	b, err := json.Marshal(v)
	if err != nil {
		return nil, nil, fmt.Errorf("dato in ingresso non serializzabile")
	}
	json.Unmarshal(b, &generico)

	asset := strings.TrimSpace(cfg.Asset)
	ecoDefault := cfg.Ecosystem
	var righe []any
	switch t := generico.(type) {
	case map[string]any:
		if ecoDefault == "" {
			ecoDefault = ecosistemiGestore[stringa(t["manager"])]
		}
		if asset == "" {
			asset = strings.TrimSpace(primo(t, "asset", "host"))
		}
		l, ok := t["packages"].([]any)
		if !ok {
			return nil, nil, fmt.Errorf("l'oggetto in ingresso non ha una lista packages")
		}
		righe = l
	case []any:
		righe = t
	default:
		return nil, nil, fmt.Errorf("dato in ingresso non riconosciuto: attesa una lista di pacchetti")
	}
	if asset == "" {
		if h, err := os.Hostname(); err == nil && h != "" {
			asset = h
		} else {
			asset = "localhost"
		}
	}

	var out []Pacchetto
	var saltati []string
	visti := map[string]bool{}
	for i, r := range righe {
		m, ok := r.(map[string]any)
		if !ok {
			return nil, nil, fmt.Errorf("riga %d: atteso un oggetto con name e version", i+1)
		}
		p := Pacchetto{
			Asset:      asset,
			Nome:       strings.TrimSpace(stringa(m["name"])),
			Versione:   strings.TrimSpace(stringa(m["version"])),
			Ecosistema: strings.TrimSpace(stringa(m["ecosystem"])),
		}
		if a := strings.TrimSpace(primo(m, "asset", "host")); a != "" {
			p.Asset = a
		}
		if p.Ecosistema == "" {
			p.Ecosistema = ecoDefault
		}
		switch {
		case p.Nome == "" || len(p.Nome) > 256:
			saltati = append(saltati, fmt.Sprintf("riga %d: nome mancante o troppo lungo", i+1))
			continue
		case p.Versione == "" || len(p.Versione) > 128:
			saltati = append(saltati, p.Nome+": versione mancante")
			continue
		case p.Ecosistema == "":
			saltati = append(saltati, p.Nome+": ecosistema sconosciuto (indicalo in configurazione)")
			continue
		case !ecosistemaValido.MatchString(p.Ecosistema):
			saltati = append(saltati, p.Nome+": ecosistema non valido")
			continue
		}
		k := p.Asset + "\x00" + p.Ecosistema + "\x00" + p.Nome + "\x00" + p.Versione
		if visti[k] {
			continue
		}
		visti[k] = true
		out = append(out, p)
	}
	return out, saltati, nil
}

func primo(m map[string]any, chiavi ...string) string {
	for _, k := range chiavi {
		if s := stringa(m[k]); s != "" {
			return s
		}
	}
	return ""
}

func stringa(v any) string {
	if v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return s
	}
	return xform.ToString(v)
}
