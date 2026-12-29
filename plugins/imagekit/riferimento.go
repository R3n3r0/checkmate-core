package imagekit

import (
	"fmt"
	"net"
	"regexp"
	"strings"
)

// --- riferimento dell'immagine ---

// Ogni parte inizia con una lettera o una cifra: un valore come
// "--output=/x" arrivato da una riga di CSV non puo' essere letto da uno
// strumento come un flag.
var (
	RegistryValido   = regexp.MustCompile(`^(?:[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)*|\[[0-9A-Fa-f:.]+\])(?::[0-9]{1,5})?$`)
	componenteValido = regexp.MustCompile(`^[a-z0-9]+(?:(?:\.|_|__|-+)[a-z0-9]+)*$`)
	tagValido        = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$`)
	DigestValido     = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)
	nomeVariabile    = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)
)

// Riferimento e' un riferimento d'immagine scomposto.
type Riferimento struct {
	Registry   string // vuoto = Docker Hub
	Repository string
	Tag        string
	Digest     string
}

// LeggiRiferimento valida e scompone un riferimento d'immagine.
func LeggiRiferimento(s string) (Riferimento, error) {
	var r Riferimento
	if s == "" || len(s) > 512 {
		return r, fmt.Errorf("riferimento dell'immagine vuoto o troppo lungo")
	}
	resto := s
	if base, dig, ok := strings.Cut(resto, "@"); ok {
		if !DigestValido.MatchString(dig) {
			return r, fmt.Errorf("digest non valido in %q: atteso sha256:<64 cifre esadecimali>", Tronca(s, 120))
		}
		r.Digest, resto = dig, base
	}
	// Il primo componente e' un registry se contiene un punto o i due punti,
	// o e' localhost: e' la regola di docker.
	if primo, dopo, ok := strings.Cut(resto, "/"); ok && (strings.ContainsAny(primo, ".:[") || primo == "localhost") {
		if !RegistryValido.MatchString(primo) {
			return r, fmt.Errorf("registry %q non valido", Tronca(primo, 80))
		}
		r.Registry, resto = primo, dopo
	}
	if i := strings.LastIndexByte(resto, ':'); i >= 0 {
		if !tagValido.MatchString(resto[i+1:]) {
			return r, fmt.Errorf("tag non valido in %q", Tronca(s, 120))
		}
		r.Tag, resto = resto[i+1:], resto[:i]
	}
	for _, c := range strings.Split(resto, "/") {
		if !componenteValido.MatchString(c) {
			return r, fmt.Errorf("riferimento dell'immagine non valido: %q — ammessi [registry/]repository[:tag][@sha256:...] in minuscolo", Tronca(s, 120))
		}
	}
	r.Repository = resto
	return r, nil
}

// Stringa ricompone il riferimento come lo si e' letto.
func (r Riferimento) Stringa() string {
	s := r.Repository
	if r.Registry != "" {
		s = r.Registry + "/" + s
	}
	if r.Tag != "" {
		s += ":" + r.Tag
	}
	if r.Digest != "" {
		s += "@" + r.Digest
	}
	return s
}

// SenzaTag e' il riferimento senza tag e digest: [registry/]repository.
func (r Riferimento) SenzaTag() string {
	x := r
	x.Tag, x.Digest = "", ""
	return x.Stringa()
}

// ConDigest e' [registry/]repository@digest: il riferimento immutabile
// all'immagine indicata, da passare agli strumenti dopo averlo risolto.
func (r Riferimento) ConDigest(digest string) string {
	return r.SenzaTag() + "@" + digest
}

// Host e' l'host del registry, senza porta e parentesi. Vuoto per Docker
// Hub implicito.
func (r Riferimento) Host() string {
	h := r.Registry
	if hh, _, err := net.SplitHostPort(h); err == nil {
		h = hh
	}
	return strings.Trim(h, "[]")
}

// HostAPI e' host[:porta] a cui vanno le richieste della API del registry:
// per Docker Hub registry-1.docker.io.
func (r Riferimento) HostAPI() string {
	if RegistryNormalizzato(r.Registry) == "docker.io" {
		return "registry-1.docker.io"
	}
	return r.Registry
}

// RepositoryAPI e' il nome del repository nella API: le immagini ufficiali
// di Docker Hub stanno sotto library/.
func (r Riferimento) RepositoryAPI() string {
	if RegistryNormalizzato(r.Registry) == "docker.io" && !strings.Contains(r.Repository, "/") {
		return "library/" + r.Repository
	}
	return r.Repository
}

// RegistryNormalizzato e' il registry in minuscolo, con Docker Hub sotto un
// nome solo: vuoto, index.docker.io e registry-1.docker.io sono docker.io.
func RegistryNormalizzato(r string) string {
	r = strings.ToLower(strings.TrimSpace(r))
	switch r {
	case "", "index.docker.io", "registry-1.docker.io":
		return "docker.io"
	}
	return r
}
