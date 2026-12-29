package main

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// Il contesto di un finding e' cio' che serve per chiedere alla fonte giusta:
// distribuzione e release dell'host, pacchetto sorgente, versione installata.
// Viene, in ordine di fiducia, dalle evidenze del finding stesso
// (package-vuln di osv-lookup), dall'inventario dei pacchetti
// (ssh-host-inventory, package-inventory), dalla config (assets) e dai
// banner dei servizi (nmap-scan, banner-grab).

// Famiglie di distribuzione, che sono anche i nomi delle fonti.
const (
	famDebian = fonteDebian
	famUbuntu = fonteUbuntu
	famRedHat = fonteRedHat
)

// Origini di distribuzione e versione, dalla piu' affidabile.
const (
	origineEvidenza    = "evidence"
	origineInventario  = "inventory"
	origineConfig      = "config"
	origineBanner      = "banner"
	origineVersioneRPM = "release-tag"
)

// Distro e' una distribuzione con la sua release.
type Distro struct {
	Famiglia string
	Release  string
	// Ricostruzione e' la distribuzione derivata da RHEL (rocky,
	// almalinux): stessi pacchetti, ma i dati sono quelli di Red Hat.
	Ricostruzione string
}

func (d Distro) Vuota() bool { return d.Famiglia == "" }

func (d Distro) String() string {
	if d.Famiglia == "" {
		return ""
	}
	s := d.Famiglia
	if d.Ricostruzione != "" {
		s = d.Ricostruzione
	}
	if d.Release != "" {
		s += ":" + d.Release
	}
	return s
}

var (
	regexReleaseDebian = regexp.MustCompile(`^(\d{1,2})(?:\.\d+)?$`)
	regexReleaseUbuntu = regexp.MustCompile(`^\d{2}\.\d{2}$`)
	regexReleaseRHEL   = regexp.MustCompile(`^(\d{1,2})(?:\.\d+)?$`)
)

// ParseDistro legge la forma della config: debian:12, ubuntu:22.04, rhel:9
// (anche redhat:9), rocky:9, almalinux:9. Senza release vale solo la
// famiglia, utile quando la release si ricava dal banner.
func ParseDistro(s string) (Distro, error) {
	s = strings.ToLower(strings.TrimSpace(s))
	fam, rel, _ := strings.Cut(s, ":")
	var d Distro
	switch fam {
	case "debian":
		d.Famiglia = famDebian
		if rel != "" {
			m := regexReleaseDebian.FindStringSubmatch(rel)
			if m == nil {
				return d, fmt.Errorf("release Debian %q non valida (es. debian:12)", rel)
			}
			d.Release = m[1]
		}
	case "ubuntu":
		d.Famiglia = famUbuntu
		if rel != "" && !regexReleaseUbuntu.MatchString(rel) {
			return d, fmt.Errorf("release Ubuntu %q non valida (es. ubuntu:22.04)", rel)
		}
		d.Release = rel
	case "rhel", "redhat", "rocky", "almalinux":
		d.Famiglia = famRedHat
		if fam == "rocky" || fam == "almalinux" {
			d.Ricostruzione = fam
		}
		if rel != "" {
			m := regexReleaseRHEL.FindStringSubmatch(rel)
			if m == nil {
				return d, fmt.Errorf("release %q non valida (es. rhel:9)", rel)
			}
			d.Release = m[1]
		}
	default:
		return d, fmt.Errorf("distribuzione %q non supportata (debian, ubuntu, rhel, rocky, almalinux)", fam)
	}
	return d, nil
}

var (
	regexEcoDebian = regexp.MustCompile(`^Debian:(\d{1,2})(?:\.\d+)?$`)
	regexEcoRHEL   = regexp.MustCompile(`^(Red Hat|Rocky Linux|AlmaLinux):(?:[a-z_]+:)?(\d{1,2})(?:[.:].*)?$`)
)

// DistroDaEcosistema legge un ecosistema OSV: Debian:12, Ubuntu:22.04:LTS,
// Ubuntu:Pro:18.04:LTS, Rocky Linux:9, AlmaLinux:9, Red Hat:...:9. Gli
// ecosistemi che non sono una distribuzione supportata (npm, PyPI, Alpine)
// danno una Distro vuota.
func DistroDaEcosistema(eco string) Distro {
	eco = strings.TrimSpace(eco)
	if m := regexEcoDebian.FindStringSubmatch(eco); m != nil {
		return Distro{Famiglia: famDebian, Release: m[1]}
	}
	if m := regexEcoUbuntu.FindStringSubmatch(eco); m != nil {
		return Distro{Famiglia: famUbuntu, Release: m[2]}
	}
	if m := regexEcoRHEL.FindStringSubmatch(eco); m != nil {
		d := Distro{Famiglia: famRedHat, Release: m[2]}
		switch m[1] {
		case "Rocky Linux":
			d.Ricostruzione = "rocky"
		case "AlmaLinux":
			d.Ricostruzione = "almalinux"
		}
		return d
	}
	return Distro{}
}

// DistroDaVersioneRPM ricava RHEL dal dist tag della release (".el9_4").
func DistroDaVersioneRPM(v string) Distro {
	if f := flussoRPM(v); f != "" {
		rel := strings.TrimPrefix(f, "el")
		rel, _, _ = strings.Cut(rel, "_")
		return Distro{Famiglia: famRedHat, Release: rel}
	}
	return Distro{}
}

func senza(l []string, s string) []string {
	out := make([]string, 0, len(l))
	for _, x := range l {
		if x != s {
			out = append(out, x)
		}
	}
	return out
}

// ordinaChiavi ritorna le chiavi di una mappa in ordine.
func ordinaChiavi[T any](m map[string]T) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
