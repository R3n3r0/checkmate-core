package lockfilekit

import (
	"net/url"
	"strings"
)

// --- purl --------------------------------------------------------------------------

// Purl costruisce il package URL di una dipendenza
// (https://github.com/package-url/purl-spec). Per Go la versione ha la "v"
// del modulo, come nei purl di syft.
func Purl(ecosistema, nome, versione string) string {
	seg := func(s string) string { return url.PathEscape(s) }
	multi := func(s string) string {
		parti := strings.Split(s, "/")
		for i, p := range parti {
			parti[i] = seg(p)
		}
		return strings.Join(parti, "/")
	}
	v := "@" + seg(versione)
	switch ecosistema {
	case "npm":
		// Lo scope si scrive %40scope: "@" separa la versione.
		if strings.HasPrefix(nome, "@") {
			return "pkg:npm/%40" + multi(nome[1:]) + v
		}
		return "pkg:npm/" + multi(nome) + v
	case "Go":
		return "pkg:golang/" + multi(nome) + "@v" + seg(strings.TrimPrefix(versione, "v"))
	case "PyPI":
		return "pkg:pypi/" + seg(nome) + v
	case "crates.io":
		return "pkg:cargo/" + seg(nome) + v
	case "Packagist":
		return "pkg:composer/" + multi(nome) + v
	case "RubyGems":
		return "pkg:gem/" + seg(nome) + v
	case "Maven":
		g, a, _ := strings.Cut(nome, ":")
		return "pkg:maven/" + seg(g) + "/" + seg(a) + v
	case "NuGet":
		return "pkg:nuget/" + seg(nome) + v
	}
	return ""
}
