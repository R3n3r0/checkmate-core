package main

import (
	"net/url"
	"strings"
)

// etichettaURL e' la URL senza query, frammento ne' credenziali: puo'
// finire in un report.
func etichettaURL(u *url.URL) string {
	c := *u
	c.RawQuery, c.Fragment, c.User = "", "", nil
	return c.String()
}

// ospitiSorgenti sono gli host che servono i file di un repository: un
// lockfile letto da li' e' quello del repository, non quello in esercizio.
var ospitiSorgenti = map[string]bool{
	"raw.githubusercontent.com": true, "gitlab.com": true, "bitbucket.org": true,
	"codeberg.org": true, "gist.githubusercontent.com": true,
}

func origineURL(u *url.URL) string {
	if ospitiSorgenti[strings.ToLower(u.Hostname())] || strings.Contains(u.Path, "/-/raw/") || strings.Contains(u.Path, "/raw/") {
		return origRepo
	}
	return origProduzione
}

// assetDaURL ricava l'applicazione: github.com/<owner>/<repo> per le URL raw
// di GitHub, <host>/<gruppo>/<progetto> per GitLab, altrimenti l'origine
// schema://host[:porta] come i plugin HTTP.
func assetDaURL(u *url.URL) string {
	h := strings.ToLower(u.Hostname())
	parti := strings.Split(strings.Trim(u.Path, "/"), "/")
	switch {
	case h == "raw.githubusercontent.com" && len(parti) >= 2:
		return "github.com/" + parti[0] + "/" + parti[1]
	case strings.Contains(u.Path, "/-/raw/"):
		return h + "/" + strings.Trim(strings.SplitN(u.Path, "/-/raw/", 2)[0], "/")
	}
	o := strings.ToLower(u.Scheme) + "://" + h
	if p := u.Port(); p != "" {
		o += ":" + p
	}
	return o
}
