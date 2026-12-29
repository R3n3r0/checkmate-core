package policy

import (
	"regexp"
	"strings"
)

// segmentoImmagine è un segmento del repository di un'immagine, con il tag
// facoltativo sull'ultimo.
var segmentoImmagine = regexp.MustCompile(`^[a-z0-9]+([._-]+[a-z0-9]+)*$`)

// tagImmagine è il tag di un'immagine.
var tagImmagine = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$`)

// digestImmagine è il digest di un'immagine (sha256:…).
var digestImmagine = regexp.MustCompile(`^[a-z0-9]+([+._-][a-z0-9]+)*:[a-fA-F0-9]{32,}$`)

// registryDi è BersaglioDi per TipoImmagine: il registry del riferimento
// [registry/]repository[:tag][@digest].
func registryDi(v string) (string, bool, bool) {
	if !caratteriAmmessi(v) || strings.Contains(v, "://") {
		return "", false, false
	}
	ref := v
	if i := strings.IndexByte(ref, '@'); i >= 0 {
		if !digestImmagine.MatchString(ref[i+1:]) {
			return "", false, false
		}
		ref = ref[:i]
	}
	registry := ""
	if i := strings.IndexByte(ref, '/'); i >= 0 {
		if primo := ref[:i]; strings.ContainsAny(primo, ".:") || primo == "localhost" {
			registry, ref = primo, ref[i+1:]
		}
	}
	segmenti := strings.Split(ref, "/")
	ultimo := segmenti[len(segmenti)-1]
	if nome, tag, ok := strings.Cut(ultimo, ":"); ok {
		if !tagImmagine.MatchString(tag) {
			return "", false, false
		}
		segmenti[len(segmenti)-1] = nome
	}
	for _, s := range segmenti {
		if !segmentoImmagine.MatchString(s) {
			return "", false, false
		}
	}
	if registry == "" {
		return RegistryPredefinito, false, true
	}
	if strings.Contains(registry, "%") {
		return "", false, false
	}
	host, rete, ok := senzaSchema(registry)
	if !ok || rete {
		return "", false, false
	}
	return host, false, true
}
