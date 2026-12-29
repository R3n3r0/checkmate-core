package auth

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

// Begin avvia un login: ritorna la URL dell'IdP a cui mandare il browser e lo
// state, da legare al browser con un cookie. Nonce e code verifier PKCE
// restano sul server.
func (p *Provider) Begin(returnTo string) (authURL, state string, err error) {
	_, _, oc, err := p.load()
	if err != nil {
		return "", "", err
	}
	state, err = randomString()
	if err != nil {
		return "", "", err
	}
	nonce, err := randomString()
	if err != nil {
		return "", "", err
	}
	verifier := oauth2.GenerateVerifier()
	authURL = oc.AuthCodeURL(state, oidc.Nonce(nonce), oauth2.S256ChallengeOption(verifier))

	if p.sigillo != nil {
		b, err := json.Marshal(statoSigillato{State: state, Nonce: nonce, Verifier: verifier, ReturnTo: returnTo, Created: p.now().Unix()})
		if err != nil {
			return "", "", err
		}
		cookie, err := p.sigillo.Cifra(string(b), aadStato)
		if err != nil {
			return "", "", err
		}
		// Il cookie porta lo state con nonce e verifier, cifrati: è il
		// valore da legare al browser.
		return authURL, cookie, nil
	}

	p.pendMu.Lock()
	now := p.now()
	if len(p.pending) >= maxPending {
		for k, v := range p.pending {
			if now.Sub(v.created) > pendingTTL {
				delete(p.pending, k)
			}
		}
	}
	if len(p.pending) >= maxPending {
		p.pendMu.Unlock()
		return "", "", fmt.Errorf("troppi login in corso, riprova fra qualche minuto")
	}
	p.pending[state] = pendingLogin{nonce: nonce, verifier: verifier, returnTo: returnTo, created: now}
	p.pendMu.Unlock()

	return authURL, state, nil
}

// apri legge il login in corso dal cookie cifrato e controlla che sia
// quello dello state della query e nei tempi.
func (p *Provider) apri(cookie, queryState string) (pendingLogin, bool) {
	raw, err := p.sigillo.Decifra(cookie, aadStato)
	if err != nil {
		return pendingLogin{}, false
	}
	var st statoSigillato
	if json.Unmarshal([]byte(raw), &st) != nil || st.State == "" ||
		subtle.ConstantTimeCompare([]byte(st.State), []byte(queryState)) != 1 {
		return pendingLogin{}, false
	}
	created := time.Unix(st.Created, 0)
	now := p.now()
	if age := now.Sub(created); age < 0 || age > pendingTTL {
		return pendingLogin{}, false
	}
	p.pendMu.Lock()
	defer p.pendMu.Unlock()
	if p.usati == nil {
		p.usati = map[string]time.Time{}
	}
	if _, gia := p.usati[st.State]; gia {
		return pendingLogin{}, false
	}
	if len(p.usati) >= maxPending {
		for k, t := range p.usati {
			if now.Sub(t) > pendingTTL {
				delete(p.usati, k)
			}
		}
	}
	if len(p.usati) < maxPending {
		p.usati[st.State] = created
	}
	return pendingLogin{nonce: st.Nonce, verifier: st.Verifier, returnTo: st.ReturnTo, created: created}, true
}

// take consuma il login in corso dello state: ogni state vale una volta.
func (p *Provider) take(state string) (pendingLogin, bool) {
	p.pendMu.Lock()
	defer p.pendMu.Unlock()
	pl, ok := p.pending[state]
	delete(p.pending, state)
	if !ok || p.now().Sub(pl.created) > pendingTTL {
		return pendingLogin{}, false
	}
	return pl, true
}

// Finish completa il login dal callback: controlla che lo state della query
// sia quello del cookie del browser e di un login in corso, scambia il code
// con il code verifier, verifica l'ID token (firma, issuer, audience,
// scadenza) e il nonce. Ritorna l'identità e dove riportare l'utente.
func (p *Provider) Finish(ctx context.Context, cookieState, queryState, code string) (Identity, string, error) {
	if cookieState == "" || queryState == "" {
		return Identity{}, "", ErrState
	}
	var pl pendingLogin
	var ok bool
	if p.sigillo != nil {
		pl, ok = p.apri(cookieState, queryState)
	} else {
		if subtle.ConstantTimeCompare([]byte(cookieState), []byte(queryState)) != 1 {
			return Identity{}, "", ErrState
		}
		pl, ok = p.take(queryState)
	}
	if !ok {
		return Identity{}, "", ErrState
	}
	if code == "" {
		return Identity{}, "", fmt.Errorf("%w: code mancante", ErrBadRequest)
	}
	prov, verifier, oc, err := p.load()
	if err != nil {
		return Identity{}, "", err
	}
	ctx = p.ctx(ctx)
	tok, err := oc.Exchange(ctx, code, oauth2.VerifierOption(pl.verifier))
	if err != nil {
		return Identity{}, "", fmt.Errorf("%w: scambio del code: %v", ErrProvider, err)
	}
	raw, _ := tok.Extra("id_token").(string)
	if raw == "" {
		return Identity{}, "", fmt.Errorf("%w: la risposta del token endpoint non contiene un id_token", ErrProvider)
	}
	idt, err := verifier.Verify(ctx, raw)
	if err != nil {
		return Identity{}, "", fmt.Errorf("%w: ID token non valido: %v", ErrProvider, err)
	}
	if subtle.ConstantTimeCompare([]byte(idt.Nonce), []byte(pl.nonce)) != 1 {
		return Identity{}, "", ErrNonce
	}
	var claims map[string]any
	if err := idt.Claims(&claims); err != nil {
		return Identity{}, "", fmt.Errorf("%w: claim dell'ID token: %v", ErrProvider, err)
	}
	id := identityFrom(idt.Issuer, idt.Subject, claims)
	groups, found := claimStrings(claims, p.cfg.RolesClaim)

	// Alcuni IdP (Authentik, Keycloak senza mapper sull'ID token) mettono i
	// gruppi o l'email solo nella userinfo.
	if !found || id.Email == "" {
		if ui, err := prov.UserInfo(ctx, oauth2.StaticTokenSource(tok)); err == nil && ui.Subject == idt.Subject {
			var uc map[string]any
			if ui.Claims(&uc) == nil {
				if !found {
					groups, _ = claimStrings(uc, p.cfg.RolesClaim)
				}
				if id.Email == "" {
					extra := identityFrom(idt.Issuer, idt.Subject, uc)
					id.Email, id.EmailVerified = extra.Email, extra.EmailVerified
					if id.Name == "" {
						id.Name = extra.Name
					}
				}
			}
		}
	}
	id.Groups = groups
	id.RefreshToken, id.IDToken = tok.RefreshToken, raw
	return id, pl.returnTo, nil
}
