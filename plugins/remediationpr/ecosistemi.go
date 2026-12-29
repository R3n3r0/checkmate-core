package main

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"golang.org/x/mod/modfile"
)

func trovaGoMod(file string, b []byte, nome string) Bump {
	f, err := modfile.Parse(file, b, nil)
	if err != nil {
		return Bump{Motivo: "go.mod non interpretabile"}
	}
	for _, r := range f.Replace {
		if r.Old.Path == nome {
			return Bump{Trovato: true, Motivo: "il modulo ha un replace nel go.mod: aggiornarlo a mano"}
		}
	}
	rr := righe(b)
	for _, r := range f.Require {
		if r.Mod.Path != nome || r.Syntax == nil {
			continue
		}
		v := r.Mod.Version
		if strings.Contains(v, "+incompatible") || strings.Count(v, "-") >= 2 {
			return Bump{Trovato: true, Attuale: v, Motivo: "versione +incompatible o pseudo-versione: aggiornarla a mano"}
		}
		n := r.Syntax.Start.Line
		if n < 1 || n > len(rr) || !strings.Contains(rr[n-1], v) {
			return Bump{Trovato: true, Motivo: "riga del require non riconosciuta"}
		}
		return Bump{Trovato: true, Attuale: strings.TrimPrefix(v, "v"), Modifica: []Modifica{{Riga: n, Prima: rr[n-1]}}}
	}
	return Bump{}
}

var reSpecNpm = regexp.MustCompile(`^([\^~]|>=|=)?v?(\d+\.\d+\.\d+)$`)

func trovaPackageJSON(b []byte, nome string) Bump {
	var pj map[string]json.RawMessage
	if err := json.Unmarshal(b, &pj); err != nil {
		return Bump{Motivo: "package.json non interpretabile"}
	}
	spec := ""
	for _, sez := range []string{"dependencies", "devDependencies", "optionalDependencies"} {
		var dip map[string]string
		if raw, ok := pj[sez]; !ok || json.Unmarshal(raw, &dip) != nil {
			continue
		}
		if s, ok := dip[nome]; ok {
			spec = strings.TrimSpace(s)
			break
		}
	}
	if spec == "" {
		return Bump{}
	}
	m := reSpecNpm.FindStringSubmatch(spec)
	if m == nil {
		return Bump{Trovato: true, Motivo: fmt.Sprintf("versione %q non semplice (intervallo, tag o URL): aggiornarla a mano", troncaTesto(spec, 40))}
	}
	riga := regexp.MustCompile(`^\s*"` + regexp.QuoteMeta(nome) + `"\s*:\s*"` + regexp.QuoteMeta(spec) + `"`)
	var mod []Modifica
	for i, r := range righe(b) {
		if riga.MatchString(r) {
			mod = append(mod, Modifica{Riga: i + 1, Prima: r})
		}
	}
	if len(mod) == 0 {
		return Bump{Trovato: true, Motivo: "riga della dipendenza non riconosciuta (formato del JSON)"}
	}
	return Bump{Trovato: true, Attuale: m[2], Modifica: mod}
}

var (
	reRequisito = regexp.MustCompile(`^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?\s*==\s*([0-9][0-9A-Za-z.!+-]*)`)
	reSepPyPI   = regexp.MustCompile(`[-_.]+`)
)

// nomePyPI normalizza un nome come PEP 503.
func nomePyPI(n string) string { return strings.ToLower(reSepPyPI.ReplaceAllString(n, "-")) }

func trovaRequisiti(b []byte, nome string) Bump {
	if strings.Contains(string(b), "--hash") {
		// Con gli hash fissati un bump a mano rompe l'installazione.
		for _, r := range righe(b) {
			if m := reRequisito.FindStringSubmatch(r); m != nil && nomePyPI(m[1]) == nomePyPI(nome) {
				return Bump{Trovato: true, Motivo: "requirements con --hash: rigenerarlo con pip-compile"}
			}
		}
		return Bump{}
	}
	var mod []Modifica
	att := ""
	for i, r := range righe(b) {
		m := reRequisito.FindStringSubmatch(r)
		if m == nil || nomePyPI(m[1]) != nomePyPI(nome) {
			continue
		}
		if att != "" && m[3] != att {
			return Bump{Trovato: true, Motivo: "il pacchetto compare con versioni diverse: aggiornarlo a mano"}
		}
		att = m[3]
		mod = append(mod, Modifica{Riga: i + 1, Prima: r})
	}
	if att == "" {
		return Bump{}
	}
	return Bump{Trovato: true, Attuale: att, Modifica: mod}
}

var (
	reDipPom = regexp.MustCompile(`(?s)<dependency>(.*?)</dependency>`)
	reGruppo = regexp.MustCompile(`<groupId>\s*([^<\s]+)\s*</groupId>`)
	reArtef  = regexp.MustCompile(`<artifactId>\s*([^<\s]+)\s*</artifactId>`)
	reVerPom = regexp.MustCompile(`<version>\s*([^<\s]+)\s*</version>`)
)

func trovaPom(b []byte, nome string) Bump {
	gruppo, artefatto, ok := strings.Cut(nome, ":")
	if !ok {
		return Bump{}
	}
	s := string(b)
	var mod []Modifica
	att := ""
	rr := righe(b)
	for _, loc := range reDipPom.FindAllStringSubmatchIndex(s, -1) {
		blocco := s[loc[2]:loc[3]]
		g, a := reGruppo.FindStringSubmatch(blocco), reArtef.FindStringSubmatch(blocco)
		if g == nil || a == nil || g[1] != gruppo || a[1] != artefatto {
			continue
		}
		v := reVerPom.FindStringSubmatchIndex(blocco)
		if v == nil {
			return Bump{Trovato: true, Motivo: "versione gestita altrove (dependencyManagement o parent): aggiornarla a mano"}
		}
		ver := blocco[v[2]:v[3]]
		if strings.Contains(ver, "${") {
			return Bump{Trovato: true, Motivo: "versione da una proprieta' del pom: aggiornarla a mano"}
		}
		if att != "" && ver != att {
			return Bump{Trovato: true, Motivo: "il pacchetto compare con versioni diverse: aggiornarlo a mano"}
		}
		att = ver
		n := strings.Count(s[:loc[2]+v[2]], "\n") + 1
		if n > len(rr) || !strings.Contains(rr[n-1], ">"+ver+"<") {
			return Bump{Trovato: true, Motivo: "elemento version su piu' righe: aggiornarlo a mano"}
		}
		mod = append(mod, Modifica{Riga: n, Prima: rr[n-1]})
	}
	if att == "" {
		return Bump{}
	}
	return Bump{Trovato: true, Attuale: att, Modifica: mod}
}
