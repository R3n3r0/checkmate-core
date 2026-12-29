package main

// GraphQL: riconoscimento dell'endpoint con una query { __typename }, una
// introspection ridotta (nomi dei tipi radice e dei loro campi, non lo schema
// intero) e la ricerca degli IDE web (GraphiQL, Playground, Altair, Apollo
// Sandbox, Voyager) con una GET che chiede HTML. Sono richieste di sola
// lettura: nessuna mutation viene mai inviata.

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
)

const (
	queryTypename = `{"query":"query checkmate { __typename }"}`
	// queryIntrospezione chiede solo i campi dei tipi radice: basta a sapere
	// se l'introspection e' aperta e quante operazioni espone, senza
	// scaricare uno schema che puo' pesare megabyte.
	queryIntrospezione = `{"query":"query checkmateIntrospection { __schema { queryType { name fields { name } } mutationType { name fields { name } } subscriptionType { name fields { name } } types { name } } }"}`
)

// ide sono le firme degli IDE web di GraphQL, nell'ordine in cui si
// cercano nel corpo (minuscolo).
var ide = []struct{ nome, firma string }{
	{"graphiql", "graphiql"},
	{"graphql-playground", "graphql-playground"},
	{"graphql-playground", "graphql playground"},
	{"altair", "altair graphql"},
	{"apollo-sandbox", "embeddable-sandbox"},
	{"apollo-sandbox", "apollo sandbox"},
	{"graphql-voyager", "graphql-voyager"},
}

// esitoGraphQL e' cio' che si e' visto su un percorso.
type esitoGraphQL struct {
	Path          string
	Endpoint      bool
	Introspection bool
	IDE           string
	Tipi          int
	Campi         map[string][]string // query, mutation, subscription -> campi
}

// rispostaGraphQL e' la forma minima di una risposta GraphQL.
type rispostaGraphQL struct {
	Data   map[string]json.RawMessage `json:"data"`
	Errors []json.RawMessage          `json:"errors"`
}

// sondaGraphQL prova un percorso. ok e' falso se una richiesta non ha avuto
// risposta (errore di rete): allora l'esito non e' affidabile.
func (a *analisi) sondaGraphQL(ctx context.Context, p string) (esitoGraphQL, bool) {
	e := esitoGraphQL{Path: p}
	u := &url.URL{Scheme: a.base.Scheme, Host: a.base.Host, Path: p}
	r, err := a.richiesta(ctx, http.MethodPost, u, "application/json", strings.NewReader(queryTypename), maxCorpoGraphQL)
	if err != nil {
		a.avvisa("GraphQL %s: %s", p, err)
		return e, false
	}
	if r.Status < 500 && sembraGraphQL(r.Corpo) {
		e.Endpoint = true
	}
	if e.Endpoint && a.o.Introspection {
		r, err := a.richiesta(ctx, http.MethodPost, u, "application/json", strings.NewReader(queryIntrospezione), maxCorpoIntrospezione)
		if err != nil {
			a.avvisa("introspection su %s: %s", p, err)
			return e, false
		}
		e.Introspection, e.Tipi, e.Campi = leggiIntrospezione(r.Corpo)
	}
	// L'IDE si cerca anche se il POST non ha risposto da GraphQL: molti server
	// servono l'IDE in GET e accettano le query solo con un token.
	r, err = a.richiesta(ctx, http.MethodGet, u, "text/html,application/xhtml+xml", nil, maxCorpoPagina)
	if err != nil {
		a.avvisa("IDE GraphQL su %s: %s", p, err)
		return e, false
	}
	if r.Status == http.StatusOK && strings.Contains(strings.ToLower(r.Header.Get("Content-Type")), "html") {
		basso := strings.ToLower(string(r.Corpo))
		for _, i := range ide {
			if strings.Contains(basso, i.firma) {
				e.IDE = i.nome
				break
			}
		}
	}
	return e, true
}

// sembraGraphQL riconosce una risposta GraphQL: data.__typename, oppure un
// elenco errors (un server che rifiuta la query anonima risponde comunque
// nel formato GraphQL).
func sembraGraphQL(corpo []byte) bool {
	var r rispostaGraphQL
	if json.Unmarshal(corpo, &r) != nil {
		return false
	}
	if _, ok := r.Data["__typename"]; ok {
		return true
	}
	return len(r.Errors) > 0 && r.Data == nil && strings.Contains(string(corpo), "message")
}

// leggiIntrospezione ritorna se lo schema e' stato restituito, quanti tipi ha
// e i nomi dei campi dei tipi radice (al massimo maxCampiGraphQL in tutto).
func leggiIntrospezione(corpo []byte) (bool, int, map[string][]string) {
	var r struct {
		Data struct {
			Schema *struct {
				Query        *tipoRadice `json:"queryType"`
				Mutation     *tipoRadice `json:"mutationType"`
				Subscription *tipoRadice `json:"subscriptionType"`
				Types        []struct {
					Name string `json:"name"`
				} `json:"types"`
			} `json:"__schema"`
		} `json:"data"`
	}
	if json.Unmarshal(corpo, &r) != nil || r.Data.Schema == nil {
		return false, 0, nil
	}
	s := r.Data.Schema
	campi := map[string][]string{}
	n := 0
	for _, t := range []struct {
		nome string
		tipo *tipoRadice
	}{{"query", s.Query}, {"mutation", s.Mutation}, {"subscription", s.Subscription}} {
		if t.tipo == nil {
			continue
		}
		for _, f := range t.tipo.Fields {
			if n >= maxCampiGraphQL {
				break
			}
			if nome := strings.TrimSpace(f.Name); nome != "" {
				campi[t.nome] = append(campi[t.nome], tronca(nome, 120))
				n++
			}
		}
	}
	return true, len(s.Types), campi
}

type tipoRadice struct {
	Name   string `json:"name"`
	Fields []struct {
		Name string `json:"name"`
	} `json:"fields"`
}
