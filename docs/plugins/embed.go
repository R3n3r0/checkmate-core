// Package plugindocs incorpora nel binario le schede dei plugin inclusi
// (docs/plugins/*.md), che la console mostra nel dettaglio di ogni plugin.
package plugindocs

import (
	"embed"
	"io/fs"
	"sort"
	"strings"
)

//go:embed *.md
var cards embed.FS

// aliases collega i nomi di manifest che non coincidono con il nome della
// scheda. Di norma la scheda si chiama come il manifest (tls-check.md per
// "tls-check"): qui vanno solo le eccezioni.
var aliases = map[string]string{}

// Lookup ritorna la scheda Markdown del plugin con quel nome di manifest.
func Lookup(manifestName string) (string, bool) {
	name := manifestName
	if a, ok := aliases[name]; ok {
		name = a
	}
	// Il nome arriva dal manifest di un plugin: niente percorsi.
	if name == "" || strings.ContainsAny(name, `/\`) || strings.HasPrefix(name, ".") {
		return "", false
	}
	// Scheda monolingua <nome>.md (repo privato) o varianti localizzate
	// <nome>.en.md/.it.md (sito docs bilingue open-core): si preferisce la .md,
	// poi l'inglese come lingua di default della console.
	for _, suf := range []string{".md", ".en.md", ".it.md"} {
		if b, err := cards.ReadFile(name + suf); err == nil {
			return string(b), true
		}
	}
	return "", false
}

// Names elenca le schede incorporate, senza estensione e in ordine. Le varianti
// localizzate <nome>.en.md/.it.md (open-core) collassano sullo stesso <nome>.
func Names() []string {
	ents, _ := fs.ReadDir(cards, ".")
	visti := make(map[string]bool, len(ents))
	for _, e := range ents {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".md") {
			continue
		}
		n := e.Name()
		for _, suf := range []string{".en.md", ".it.md", ".md"} {
			if base, ok := strings.CutSuffix(n, suf); ok {
				n = base
				break
			}
		}
		visti[n] = true
	}
	out := make([]string, 0, len(visti))
	for n := range visti {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}
