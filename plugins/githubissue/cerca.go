package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	neturl "net/url"
	"sort"
	"strings"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/consegna"
)

// cerca trova gli issue esistenti per v (le pull request si scartano).
func (c *client) cerca(ctx context.Context, v consegna.Voce) ([]issue, error) {
	var grezzi []issueAPI
	etichetta := consegna.Etichetta(v.Impronta)
	if c.imp.Dedupe == "marker" {
		q := fmt.Sprintf(`repo:%s/%s is:issue in:body "checkmate:fingerprint=%s"`, c.imp.Owner, c.imp.Repo, v.Impronta)
		path := "/search/issues?per_page=" + fmt.Sprint(perPagina) + "&q=" + neturl.QueryEscape(q)
		r, err := c.chiama(ctx, c.idempotente, http.MethodGet, path, "ricerca degli issue esistenti", nil)
		if err != nil {
			return nil, err
		}
		var rr struct {
			Items []issueAPI `json:"items"`
		}
		if err := json.Unmarshal(r.Corpo, &rr); err != nil {
			return nil, fmt.Errorf("ricerca degli issue esistenti: risposta non interpretabile")
		}
		for _, it := range rr.Items {
			// La ricerca e' a parole: si tiene solo chi ha il marcatore esatto.
			if strings.Contains(it.Body, marcatore(v.Impronta)) {
				grezzi = append(grezzi, it)
			}
		}
	} else {
		path := c.repo() + "/issues?state=all&per_page=" + fmt.Sprint(perPagina) + "&labels=" + neturl.QueryEscape(etichetta)
		r, err := c.chiama(ctx, c.idempotente, http.MethodGet, path, "ricerca degli issue esistenti", nil)
		if err != nil {
			return nil, err
		}
		if err := json.Unmarshal(r.Corpo, &grezzi); err != nil {
			return nil, fmt.Errorf("ricerca degli issue esistenti: risposta non interpretabile")
		}
	}
	var out []issue
	for _, g := range grezzi {
		if len(g.PullRequest) > 0 && string(g.PullRequest) != "null" || g.Number <= 0 {
			continue
		}
		out = append(out, g.issue())
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].numero < out[j].numero })
	return out, nil
}

func etichettaGravita(s plugincontract.Severity) string { return "checkmate-sev-" + string(s) }

func (c *client) etichette(v consegna.Voce) []string {
	out := []string{"checkmate", consegna.Etichetta(v.Impronta), etichettaGravita(v.Severity)}
	return append(out, c.imp.Etichette...)
}

// riallinea calcola le etichette di un issue esistente: quelle che ha, meno
// la vecchia gravita', piu' quelle di checkmate.
func (c *client) riallinea(is issue, v consegna.Voce) []string {
	vista := map[string]bool{}
	var out []string
	for _, l := range is.etichette {
		if strings.HasPrefix(l, "checkmate-sev-") || vista[l] {
			continue
		}
		vista[l] = true
		out = append(out, l)
	}
	for _, l := range c.etichette(v) {
		if !vista[l] {
			vista[l] = true
			out = append(out, l)
		}
	}
	return out
}
