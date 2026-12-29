package main

import (
	"encoding/json"
	"strings"

	"go-va-continous-scanner/plugins/consegna"
)

// issue e' un issue esistente.
type issue struct {
	numero    int
	titolo    string
	url       string
	etichette []string
	chiuso    bool
}

func (i issue) cambiato(v consegna.Voce, titolo bool) (bool, string) {
	prima := ""
	for _, l := range i.etichette {
		if s, ok := strings.CutPrefix(l, "checkmate-sev-"); ok {
			prima = s
		}
	}
	return prima != string(v.Severity) || (titolo && i.titolo != sommario(v)), prima
}

type issueAPI struct {
	Number  int    `json:"number"`
	Title   string `json:"title"`
	State   string `json:"state"`
	Body    string `json:"body"`
	HTMLURL string `json:"html_url"`
	Labels  []struct {
		Name string `json:"name"`
	} `json:"labels"`
	PullRequest json.RawMessage `json:"pull_request"`
}

func (a issueAPI) issue() issue {
	is := issue{numero: a.Number, titolo: a.Title, chiuso: a.State == "closed"}
	// html_url arriva dal server: si riporta solo se e' una URL https
	// pulita, ed e' comunque solo un dato.
	if consegna.LinkSicuro(a.HTMLURL) && strings.HasPrefix(a.HTMLURL, "https://") && len(a.HTMLURL) < 512 {
		is.url = a.HTMLURL
	}
	for _, l := range a.Labels {
		is.etichette = append(is.etichette, l.Name)
	}
	return is
}

// marcatore e' il commento HTML nascosto nel corpo dell'issue.
func marcatore(impronta string) string { return "<!-- checkmate:fingerprint=" + impronta + " -->" }
