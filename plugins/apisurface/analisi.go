package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/findingkit"
)

// specTrovata e' una specifica letta con successo.
type specTrovata struct {
	URL    *url.URL
	Spec   *Specifica
	Server []serverDichiarato
	// BasePath e' il percorso da anteporre alle operazioni per il probe:
	// quello del primo server sullo stesso host, o il basePath di Swagger 2.
	BasePath string
	// Sondabile: la specifica non dichiara server, o ne dichiara almeno uno
	// sullo stesso host. Se tutti i server sono altrove le operazioni vivono
	// su un altro host, che il probe non contatta.
	Sondabile bool
	Probe     map[int]esitoProbe // indice dell'operazione -> esito
}

type esitoProbe struct {
	Status int    `json:"status"`
	Esito  string `json:"outcome"` // open, protected, other
}

// docsTrovata e' una pagina di documentazione interattiva.
type docsTrovata struct {
	Path     string `json:"path"`
	Prodotto string `json:"product"`
}

// analisi e' lo stato di un'esecuzione.
type analisi struct {
	o      opzioni
	base   *url.URL
	client *http.Client

	spec      []specTrovata
	graphql   []esitoGraphQL
	docs      []docsTrovata
	richieste int
	probe     int
	avvisi    []string
	// raggiunto: almeno una richiesta ha avuto risposta.
	raggiunto bool
	// incompleto: un controllo non ha avuto risposta; i finding non escono.
	incompleto string
	findings   []plugincontract.Finding
	relazioni  []findingkit.Relazione
	viste      map[string]bool
	// chiavi sono le Key gia' emesse: due endpoint GraphQL con
	// l'introspection aperta, o la stessa operazione in due specifiche, sono
	// lo stesso finding.
	chiavi   map[string]bool
	troncate int
}

func (a *analisi) avvisa(format string, args ...any) {
	if len(a.avvisi) < maxAvvisi {
		a.avvisi = append(a.avvisi, fmt.Sprintf(format, args...))
	}
}

func (a *analisi) incompleta(motivo string) {
	if a.incompleto == "" {
		a.incompleto = motivo
	}
}

// risposta e' cio' che di una risposta serve.
type risposta struct {
	Status int
	Header http.Header
	Corpo  []byte
	Finale *url.URL
	Oltre  bool
}

// richiesta esegue una richiesta senza credenziali. Un errore vuol dire
// nessuna risposta (rete, TLS, timeout, netguard), e rende l'esito
// incompleto.
func (a *analisi) richiesta(ctx context.Context, metodo string, u *url.URL, accept string, corpo io.Reader, max int64) (*risposta, error) {
	rctx, cancel := context.WithTimeout(ctx, timeoutRichiesta)
	defer cancel()
	req, err := http.NewRequestWithContext(rctx, metodo, u.String(), corpo)
	if err != nil {
		return nil, fmt.Errorf("richiesta non valida: %s", pulisci(err))
	}
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Accept", accept)
	if corpo != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	a.richieste++
	resp, err := a.client.Do(req)
	if err != nil {
		a.incompleta("almeno una richiesta non ha avuto risposta")
		return nil, errors.New(pulisci(err))
	}
	defer resp.Body.Close()
	a.raggiunto = true
	letto, err := io.ReadAll(io.LimitReader(resp.Body, max+1))
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) {
		a.incompleta("almeno una risposta non e' stata letta per intero")
		return nil, fmt.Errorf("lettura della risposta fallita: %s", pulisci(err))
	}
	r := &risposta{Status: resp.StatusCode, Header: resp.Header, Finale: resp.Request.URL}
	if int64(len(letto)) > max {
		r.Oltre, letto = true, letto[:max]
	}
	r.Corpo = letto
	return r, nil
}
