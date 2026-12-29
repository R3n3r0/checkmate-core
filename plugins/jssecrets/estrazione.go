package main

import (
	"fmt"
	"net/netip"
	"net/url"
	"path"
	"regexp"
	"strings"

	"go-va-continous-scanner/plugins/secretmask"
)

var (
	urlAssol  = regexp.MustCompile(`\bhttps?://([A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*)(?::[0-9]{1,5})?(/[^\s"'\x60<>()\\{}]*)?`)
	percorsoJ = regexp.MustCompile(`["'\x60](/[A-Za-z_][A-Za-z0-9_\-./~%{}:$]{1,200})["'\x60]`)
	suffissiI = []string{".internal", ".local", ".lan", ".corp", ".intranet", ".localdomain", ".home.arpa", ".svc", ".cluster.local", ".intra", ".priv"}
)

// analizza cerca segreti, endpoint e host in un testo. Ritorna il numero di
// segreti trovati.
func (s *scansione) analizza(testo, luogo string) int {
	n := 0
	for _, c := range Cerca(testo, s.o.Regole) {
		chiave, err := secretmask.Chiave(c.Regola, c.Valore)
		if err != nil {
			s.avvisa("segreto della regola %s scartato: chiave non costruibile", c.Regola)
			continue
		}
		n++
		t := s.segreti[chiave]
		if t == nil {
			t = &trovato{c: c, chiave: chiave}
			s.segreti[chiave] = t
			s.ordine = append(s.ordine, chiave)
		}
		t.occorrenze++
		dove := fmt.Sprintf("%s:%d", luogo, c.Riga)
		if len(t.luoghi) < maxLuoghi && !contiene(t.luoghi, dove) {
			t.luoghi = append(t.luoghi, dove)
		}
	}
	for _, m := range urlAssol.FindAllStringSubmatch(testo, maxRighe) {
		h := strings.ToLower(m[1])
		if s.stessoSito(h) || interno(h) {
			if h != strings.ToLower(s.b.Sito.Hostname()) && len(s.host) < maxRighe {
				s.host[h] = true
			}
		}
		if s.stessoSito(h) {
			if u, err := url.Parse(m[0]); err == nil {
				s.aggiungiEndpoint(u)
			}
		}
	}
	for _, m := range percorsoJ.FindAllStringSubmatch(testo, maxRighe) {
		if strings.HasPrefix(m[1], "//") {
			continue
		}
		if u, err := s.b.Sito.Parse(m[1]); err == nil {
			s.aggiungiEndpoint(u)
		}
	}
	return n
}

// estensioniStatiche non sono endpoint: sono le risorse del front-end.
var estensioniStatiche = map[string]bool{
	".png": true, ".jpg": true, ".jpeg": true, ".gif": true, ".svg": true, ".webp": true, ".ico": true,
	".woff": true, ".woff2": true, ".ttf": true, ".eot": true, ".css": true, ".map": true, ".mp4": true, ".mp3": true,
	".js": true, ".mjs": true,
}

func (s *scansione) aggiungiEndpoint(u *url.URL) {
	if len(s.endpoint) >= maxRighe || u.Host == "" {
		return
	}
	if estensioniStatiche[strings.ToLower(path.Ext(u.Path))] || u.Path == "" || u.Path == "/" {
		return
	}
	s.endpoint[Pulita(u)] = true
}

// interno riconosce i nomi e gli indirizzi che non dovrebbero comparire nel
// codice pubblico: IP privati e suffissi delle reti interne.
func interno(h string) bool {
	if ip, err := netip.ParseAddr(h); err == nil {
		return ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast()
	}
	if h == "localhost" {
		return true
	}
	for _, s := range suffissiI {
		if strings.HasSuffix(h, s) {
			return true
		}
	}
	return false
}

func contiene(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}
