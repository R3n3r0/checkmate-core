package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	neturl "net/url"
	"strings"

	"go-va-continous-scanner/plugins/consegna"
)

const (
	maxRispostaRicerca = 2 << 20
	maxRispostaAltro   = 256 << 10
	perPagina          = 30
	maxSommario        = 256
	maxDettaglio       = 5000
	maxEvidenza        = 3000
)

type client struct {
	imp         impostazioni
	auth        string
	segreti     []string
	idempotente consegna.Chiamata
	creazione   consegna.Chiamata
}

func nuovoClient(imp impostazioni) (*client, error) {
	token, err := consegna.SegretoPer("token_env", imp.TokenEnv, imp.base)
	if err != nil {
		return nil, err
	}
	hc, err := consegna.Client(consegna.OpzioniTLS{CAFile: imp.CAFile, ServerName: imp.ServerName, SaltaVerifica: imp.SaltaVerifica})
	if err != nil {
		return nil, err
	}
	c := &client{imp: imp, auth: "Bearer " + token, segreti: []string{token}}
	c.idempotente = consegna.Chiamata{Client: hc, Tentativi: imp.tentativi, MaxCorpo: maxRispostaRicerca, Idempotente: true, Segreti: c.segreti}
	c.creazione = consegna.Chiamata{Client: hc, Tentativi: imp.tentativi, MaxCorpo: maxRispostaAltro, Idempotente: false, Segreti: c.segreti}
	return c, nil
}

func (c *client) repo() string {
	return "/repos/" + neturl.PathEscape(c.imp.Owner) + "/" + neturl.PathEscape(c.imp.Repo)
}

func (c *client) chiama(ctx context.Context, ch consegna.Chiamata, metodo, path, op string, corpo any) (consegna.Risposta, error) {
	var b []byte
	if corpo != nil {
		var err error
		if b, err = json.Marshal(corpo); err != nil {
			return consegna.Risposta{}, fmt.Errorf("%s: %w", op, err)
		}
	}
	r, err := ch.Esegui(ctx, func(ctx context.Context) (*http.Request, error) {
		var body *bytes.Reader
		if b != nil {
			body = bytes.NewReader(b)
		} else {
			body = bytes.NewReader(nil)
		}
		req, err := http.NewRequestWithContext(ctx, metodo, c.imp.base+path, body)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", c.auth)
		req.Header.Set("Accept", "application/vnd.github+json")
		req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
		req.Header.Set("User-Agent", "checkmate-github-issue/"+versione)
		if b != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		return req, nil
	})
	if err != nil {
		return r, fmt.Errorf("%s: %w", op, err)
	}
	if !r.OK() {
		return r, c.erroreGitHub(op, r)
	}
	return r, nil
}

func (c *client) erroreGitHub(op string, r consegna.Risposta) error {
	var e struct {
		Messaggio string `json:"message"`
		Errori    []struct {
			Campo  string `json:"field"`
			Codice string `json:"code"`
			Msg    string `json:"message"`
		} `json:"errors"`
	}
	if json.Unmarshal(r.Corpo, &e) == nil && e.Messaggio != "" {
		parti := []string{e.Messaggio}
		for _, x := range e.Errori {
			parti = append(parti, strings.TrimSpace(x.Campo+" "+x.Codice+" "+x.Msg))
		}
		r.Corpo = []byte(strings.Join(parti, "; "))
	}
	switch {
	case r.Status == http.StatusUnauthorized:
		return fmt.Errorf("%s: GitHub ha rifiutato il token (401): controlla token_env", op)
	case r.Status == http.StatusForbidden && r.Header.Get("X-RateLimit-Remaining") == "0":
		return fmt.Errorf("%s: limite di richieste GitHub esaurito, riprova piu' tardi", op)
	case r.Status == http.StatusForbidden:
		return consegna.ErroreStatus(op+" (permessi insufficienti o limite secondario)", r, c.segreti...)
	case r.Status == http.StatusNotFound:
		return fmt.Errorf("%s: repository non trovato, o il token non vi ha accesso (404)", op)
	case r.Status == http.StatusGone:
		return fmt.Errorf("%s: gli issue sono disattivati nel repository (410)", op)
	}
	return consegna.ErroreStatus(op, r, c.segreti...)
}
