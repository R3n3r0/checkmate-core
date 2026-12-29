package controller

import (
	"context"
	"fmt"
	"strings"

	"github.com/gin-gonic/gin"
	"go-va-continous-scanner/middleware"
	"go-va-continous-scanner/services/accesso"
	"go-va-continous-scanner/services/identita"
	"go-va-continous-scanner/services/policy"
	"go-va-continous-scanner/services/runctx"
)

// IngaggiPerLancio risolve l'ingaggio a cui un lancio lega un run: la Versione
// con cui legarlo se è usabile (attivo e visibile a chi lancia), un errore se
// no (fail-closed, il run non parte legato a un ingaggio inservibile). La
// soddisfa *engagementstore.Store (PerLancio).
type IngaggiPerLancio interface {
	PerLancio(id uint, acc accesso.Accesso) (uint, error)
}

// lancioDi è chi lancia un run con la richiesta, dal Principal di Guard, per
// la policy (Soggetto e Origine di policy.Richiesta) e per le richieste di
// approvazione che apre (Richiedenti, identitaDi):
//
//   - una sessione SSO è una persona dalla console (OrigineManuale);
//   - un token API creato dalla console è un'apikey, API_TOKEN e
//     ADMIN_TOKEN sono un token: entrambi OrigineAPI. Per un token API fra
//     i Richiedenti c'è anche chi l'ha creato (richiedentiDi);
//   - senza credenziali (loopback senza autenticazione) il soggetto e
//     l'origine non si sanno e restano vuoti.
func lancioDi(c *gin.Context) runctx.Lancio {
	p, ok := middleware.PrincipalOf(c)
	if !ok {
		return runctx.Lancio{}
	}
	s := policy.Soggetto{Ruolo: p.Role, Team: strings.Join(p.Teams, ","), PerTeam: p.PerTeam}
	chi := richiedentiDi(p)
	switch p.Auth {
	case middleware.AuthOIDC:
		s.Tipo, s.Nome = policy.SoggettoPersona, p.Actor()
		return runctx.Lancio{Soggetto: s, Origine: policy.OrigineManuale, Richiedenti: chi}
	case middleware.AuthAPIKey:
		s.Tipo, s.Nome = policy.SoggettoAPIKey, p.Name
		return runctx.Lancio{Soggetto: s, Origine: policy.OrigineAPI, Richiedenti: chi}
	case middleware.AuthToken:
		s.Tipo = policy.SoggettoToken
		return runctx.Lancio{Soggetto: s, Origine: policy.OrigineAPI, Richiedenti: chi}
	}
	return runctx.Lancio{}
}

// identitaDi è il Principal nella forma con cui si confrontano chi lancia
// (o crea un trigger) e chi decide una richiesta della policy: una persona
// con subject ed email (basta uno dei due a riconoscerla, anche se l'IdP
// manda l'email una volta e un'altra no), un token API con il suo ID, un
// token statico; nessuno senza credenziali.
func identitaDi(p middleware.Principal) identita.Identita {
	switch p.Auth {
	case middleware.AuthOIDC:
		return identita.DiPersona(p.Subject, p.Email)
	case middleware.AuthAPIKey:
		return identita.DiAPIKey(p.KeyID, p.Name)
	case middleware.AuthToken:
		return identita.DiToken()
	}
	return identita.Identita{}
}

// richiedentiDi sono le identità che rispondono di ciò che il Principal
// lancia (un run, un trigger) e non ne decidono le richieste della policy:
// la sua (identitaDi) e, per un token API, chi l'ha creato
// (Principal.KeyCreatedBy, identitaDelCreatore). Chi crea un token non
// approva così i nodi che lancia con il token. Un token creato prima che lo
// si salvasse, o senza credenziali, ha il solo token.
func richiedentiDi(p middleware.Principal) []identita.Identita {
	chi := []identita.Identita{identitaDi(p)}
	if p.Auth == middleware.AuthAPIKey {
		if i := identitaDelCreatore(p.KeyCreatedBy); !i.Vuota() {
			chi = append(chi, i)
		}
	}
	return chi
}

// identitaDelCreatore rilegge model.APIKey.CreatedBy, scritto da attoreDi
// alla creazione del token (da un admin):
//
//   - "token <ruolo>" (ADMIN_TOKEN) è un token statico: i token statici
//     sono tutti uguali, quindi nessuno di loro decide;
//   - l'accesso locale senza autenticazione, o un valore vuoto (un token
//     creato prima del campo), è nessuno;
//   - "api-key <nome>" (un token che crea token: oggi non succede, serve
//     admin) è quel token, riconosciuto dal nome;
//   - altrimenti è l'utente SSO: Principal.Actor, cioè l'email o, se l'IdP
//     non la manda, il subject. Non si sa quale dei due, e vale per
//     entrambi (identita.DiSoggetto).
func identitaDelCreatore(attore string) identita.Identita {
	switch {
	case attore == "" || attore == attoreLocale:
		return identita.Identita{}
	case strings.HasPrefix(attore, prefissoAttoreToken):
		return identita.DiToken()
	case strings.HasPrefix(attore, "api-key "):
		return identita.DiAPIKey(0, strings.TrimPrefix(attore, "api-key "))
	}
	return identita.DiSoggetto(identita.Persona, attore)
}

// richiedentiDella è richiedentiDi del Principal della richiesta; nessuno
// senza Principal.
func richiedentiDella(c *gin.Context) []identita.Identita {
	p, ok := middleware.PrincipalOf(c)
	if !ok {
		return nil
	}
	return richiedentiDi(p)
}

// conLancio è il contesto della richiesta segnato con lancioDi.
func conLancio(c *gin.Context) context.Context {
	return runctx.ConLancio(c.Request.Context(), lancioDi(c))
}

// lancioLegato è lancioDi con, se ingaggioID != 0, l'ingaggio a cui legare il
// run risolto da ingaggi (PerLancio: fail-closed, attivo e visibile a chi
// lancia). Un errore ferma il lancio prima che parta: non si lega un run a un
// ingaggio che non si può usare. ingaggioID 0 è il comportamento storico.
func lancioLegato(c *gin.Context, ingaggi IngaggiPerLancio, ingaggioID uint) (runctx.Lancio, error) {
	l := lancioDi(c)
	if ingaggioID == 0 {
		return l, nil
	}
	if ingaggi == nil {
		return runctx.Lancio{}, fmt.Errorf("gli ingaggi non sono collegati: un run non vi si può legare")
	}
	ver, err := ingaggi.PerLancio(ingaggioID, middleware.AccessoOf(c))
	if err != nil {
		return runctx.Lancio{}, err
	}
	l.IngaggioID, l.IngaggioVersione = ingaggioID, ver
	return l, nil
}
