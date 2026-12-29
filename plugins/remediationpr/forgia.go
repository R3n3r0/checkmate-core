package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	neturl "net/url"
	"strings"

	"go-va-continous-scanner/plugins/consegna"
)

const (
	maxRispostaFile  = 8 << 20
	maxRispostaAltro = 256 << 10
	maxFileManifest  = 4 << 20
)

// errNonTrovato e' un 404: file o branch che non c'e'.
var errNonTrovato = errors.New("non trovato")

// FileRemoto e' un file letto dal repository.
type FileRemoto struct {
	Contenuto []byte
	// Rif e' cio' che la scrittura chiede per non sovrascrivere una versione
	// diversa: lo sha del blob su GitHub, l'ultimo commit su GitLab.
	Rif string
}

// RichiestaPR e' una PR da aprire: un branch nuovo da Base, un commit che
// cambia un file, la PR (o MR) in bozza.
type RichiestaPR struct {
	Base, Ramo, Percorso string
	Contenuto            []byte
	Rif                  string
	Messaggio            string
	Titolo, Corpo        string
	Etichette            []string
}

// forgia e' cio' che il nodo usa di GitHub e GitLab.
type forgia interface {
	RamoDefault(ctx context.Context) (string, error)
	LeggiFile(ctx context.Context, ramo, percorso string) (FileRemoto, error)
	EsisteRamo(ctx context.Context, ramo string) (bool, error)
	ApriPR(ctx context.Context, r RichiestaPR) (int, string, error)
}

// client e' la parte comune: chiamate con tetti, ritentativi e segreti tolti
// dagli errori (plugins/consegna), tutto via netguard.
type client struct {
	imp         impostazioni
	intesta     func(*http.Request)
	segreti     []string
	idempotente consegna.Chiamata
	scrittura   consegna.Chiamata
	lettura     consegna.Chiamata
}

// nuovaForgia e' sostituibile nei test.
var nuovaForgia = func(imp impostazioni) (forgia, error) {
	token, err := consegna.SegretoPer("token_env", imp.TokenEnv, imp.base)
	if err != nil {
		return nil, err
	}
	hc, err := consegna.Client(consegna.OpzioniTLS{CAFile: imp.CAFile, ServerName: imp.ServerName, SaltaVerifica: imp.SaltaVerifica})
	if err != nil {
		return nil, err
	}
	c := &client{imp: imp, segreti: []string{token}}
	c.idempotente = consegna.Chiamata{Client: hc, Tentativi: imp.tentativi, MaxCorpo: maxRispostaAltro, Idempotente: true, Segreti: c.segreti}
	c.lettura = consegna.Chiamata{Client: hc, Tentativi: imp.tentativi, MaxCorpo: maxRispostaFile, Idempotente: true, Segreti: c.segreti}
	c.scrittura = consegna.Chiamata{Client: hc, Tentativi: imp.tentativi, MaxCorpo: maxRispostaAltro, Idempotente: false, Segreti: c.segreti}
	if imp.Provider == provGitLab {
		c.intesta = func(r *http.Request) { r.Header.Set("PRIVATE-TOKEN", token) }
		return &gitlab{c}, nil
	}
	c.intesta = func(r *http.Request) {
		r.Header.Set("Authorization", "Bearer "+token)
		r.Header.Set("Accept", "application/vnd.github+json")
		r.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	}
	return &github{c}, nil
}

func (c *client) chiama(ctx context.Context, ch consegna.Chiamata, metodo, percorso, op string, corpo any) (consegna.Risposta, error) {
	var b []byte
	if corpo != nil {
		var err error
		if b, err = json.Marshal(corpo); err != nil {
			return consegna.Risposta{}, fmt.Errorf("%s: %w", op, err)
		}
	}
	r, err := ch.Esegui(ctx, func(ctx context.Context) (*http.Request, error) {
		req, err := http.NewRequestWithContext(ctx, metodo, c.imp.base+percorso, bytes.NewReader(b))
		if err != nil {
			return nil, err
		}
		c.intesta(req)
		req.Header.Set("User-Agent", "checkmate-remediation-pr/"+versione)
		if b != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		return req, nil
	})
	if err != nil {
		return r, fmt.Errorf("%s: %w", op, err)
	}
	if r.Status == http.StatusNotFound {
		return r, fmt.Errorf("%s: %w", op, errNonTrovato)
	}
	if !r.OK() {
		return r, c.errore(op, r)
	}
	return r, nil
}

func (c *client) errore(op string, r consegna.Risposta) error {
	switch r.Status {
	case http.StatusUnauthorized:
		return fmt.Errorf("%s: il provider ha rifiutato il token (401): controlla token_env", op)
	case http.StatusForbidden:
		return consegna.ErroreStatus(op+" (permessi insufficienti: il token deve poter scrivere contenuti e pull request)", r, c.segreti...)
	}
	return consegna.ErroreStatus(op, r, c.segreti...)
}

// segmenti fa l'escape di ogni segmento di un percorso, lasciando le barre.
func segmenti(p string) string {
	parti := strings.Split(p, "/")
	for i, s := range parti {
		parti[i] = neturl.PathEscape(s)
	}
	return strings.Join(parti, "/")
}
