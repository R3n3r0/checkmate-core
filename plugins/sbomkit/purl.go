package sbomkit

import (
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

// --- purl ---

// Purl e' un package URL scomposto (https://github.com/package-url/purl-spec).
type Purl struct {
	Tipo       string
	Namespace  string
	Nome       string
	Versione   string
	Qualifiers map[string]string
}

// LeggiPurl scompone pkg:tipo/namespace/nome@versione?qualificatori#subpath.
func LeggiPurl(s string) (Purl, error) {
	var p Purl
	if len(s) > 1024 {
		return p, fmt.Errorf("purl troppo lungo")
	}
	resto, ok := strings.CutPrefix(s, "pkg:")
	if !ok {
		return p, fmt.Errorf("purl senza prefisso pkg:")
	}
	resto = strings.TrimLeft(resto, "/")
	resto, _, _ = strings.Cut(resto, "#")
	resto, q, _ := strings.Cut(resto, "?")
	if i := strings.LastIndexByte(resto, '@'); i >= 0 {
		v, err := url.PathUnescape(resto[i+1:])
		if err != nil {
			return p, fmt.Errorf("versione del purl non valida")
		}
		p.Versione = v
		resto = resto[:i]
	}
	parti := strings.Split(strings.Trim(resto, "/"), "/")
	if len(parti) < 2 {
		return p, fmt.Errorf("purl senza nome")
	}
	p.Tipo = strings.ToLower(parti[0])
	dec := make([]string, 0, len(parti)-1)
	for _, x := range parti[1:] {
		d, err := url.PathUnescape(x)
		if err != nil {
			return p, fmt.Errorf("purl con caratteri non validi")
		}
		dec = append(dec, d)
	}
	p.Nome = dec[len(dec)-1]
	p.Namespace = strings.Join(dec[:len(dec)-1], "/")
	if q != "" {
		p.Qualifiers = map[string]string{}
		for _, kv := range strings.Split(q, "&") {
			k, v, _ := strings.Cut(kv, "=")
			if d, err := url.QueryUnescape(v); err == nil {
				p.Qualifiers[strings.ToLower(k)] = d
			}
		}
	}
	if p.Nome == "" {
		return p, fmt.Errorf("purl senza nome")
	}
	return p, nil
}

// SenzaVersione ricompone il purl senza versione, qualificatori e subpath:
// pkg:tipo/namespace/nome. E' l'identita' del pacchetto fra un rilascio e
// l'altro.
func (p Purl) SenzaVersione() string {
	s := "pkg:" + p.Tipo + "/"
	if p.Namespace != "" {
		s += p.Namespace + "/"
	}
	return s + p.Nome
}

// ecosistemiPurl traduce i tipi di purl degli ecosistemi di linguaggio nei
// nomi di ecosistema di OSV. Quelli delle distribuzioni dipendono anche dal
// namespace e dalla release, e sono in ecosistemaDistro.
var ecosistemiPurl = map[string]string{
	"npm":           "npm",
	"pypi":          "PyPI",
	"maven":         "Maven",
	"golang":        "Go",
	"cargo":         "crates.io",
	"nuget":         "NuGet",
	"gem":           "RubyGems",
	"composer":      "Packagist",
	"hex":           "Hex",
	"pub":           "Pub",
	"swift":         "SwiftURL",
	"cran":          "CRAN",
	"hackage":       "Hackage",
	"conan":         "ConanCenter",
	"githubactions": "GitHub Actions",
}

// codiciDebian traduce i nomi in codice delle release Debian.
var codiciDebian = map[string]string{
	"buster": "10", "bullseye": "11", "bookworm": "12", "trixie": "13",
}

var numeroRelease = regexp.MustCompile(`^([0-9]+)(?:\.([0-9]+))?`)

// release estrae la release dal qualificatore distro: "debian-12.5",
// "alpine-3.19.1", "3.19.1", "ubuntu-22.04", "bookworm".
func release(distro, prefisso string) (string, string) {
	d := strings.ToLower(strings.TrimSpace(distro))
	d = strings.TrimPrefix(d, prefisso+"-")
	d = strings.TrimPrefix(d, prefisso)
	if n, ok := codiciDebian[d]; ok && prefisso == "debian" {
		return n, ""
	}
	m := numeroRelease.FindStringSubmatch(d)
	if m == nil {
		return "", ""
	}
	return m[1], m[2]
}

// ecosistemaDistro da' l'ecosistema OSV dei pacchetti di sistema: con la
// release quando il purl la porta (Debian:12, Alpine:v3.19,
// Ubuntu:22.04:LTS), senza altrimenti.
func ecosistemaDistro(p Purl) string {
	ns := strings.ToLower(p.Namespace)
	distro := p.Qualifiers["distro"]
	switch {
	case p.Tipo == "deb" && ns == "debian":
		if mag, _ := release(distro, "debian"); mag != "" {
			return "Debian:" + mag
		}
		return "Debian"
	case p.Tipo == "deb" && ns == "ubuntu":
		mag, min := release(distro, "ubuntu")
		if mag == "" || min == "" {
			return "Ubuntu"
		}
		e := "Ubuntu:" + mag + "." + min
		// OSV distingue le LTS (le .04 degli anni pari) con il suffisso.
		if n := mag[len(mag)-1]; min == "04" && (n-'0')%2 == 0 {
			e += ":LTS"
		}
		return e
	case p.Tipo == "apk" && ns == "alpine":
		if mag, min := release(distro, "alpine"); mag != "" && min != "" {
			return "Alpine:v" + mag + "." + min
		}
		return "Alpine"
	case p.Tipo == "apk" && ns == "wolfi":
		return "Wolfi"
	case p.Tipo == "apk" && ns == "chainguard":
		return "Chainguard"
	case p.Tipo == "rpm" && ns == "rocky":
		if mag, _ := release(distro, "rocky"); mag != "" {
			return "Rocky Linux:" + mag
		}
	case p.Tipo == "rpm" && ns == "almalinux":
		if mag, _ := release(distro, "almalinux"); mag != "" {
			return "AlmaLinux:" + mag
		}
	}
	return ""
}
