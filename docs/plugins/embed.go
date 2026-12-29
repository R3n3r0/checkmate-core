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
	b, err := cards.ReadFile(name + ".md")
	if err != nil {
		return "", false
	}
	return string(b), true
}

// Names elenca le schede incorporate, senza estensione e in ordine.
func Names() []string {
	ents, _ := fs.ReadDir(cards, ".")
	out := make([]string, 0, len(ents))
	for _, e := range ents {
		if n, ok := strings.CutSuffix(e.Name(), ".md"); ok && !e.IsDir() {
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return out
}
