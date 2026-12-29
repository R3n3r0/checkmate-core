package auth

import (
	"context"
	"errors"
	"fmt"
	"net/url"

	"golang.org/x/oauth2"
)

// Rinnovo è quello che l'IdP dice di una sessione aperta al ricontrollo.
type Rinnovo struct {
	// Groups vale solo con GroupsFound: un IdP che al rinnovo non manda il
	// claim dei gruppi non dice che l'utente non ne ha.
	Groups      []string
	GroupsFound bool
	// Email vale solo con EmailFound.
	Email         string
	EmailVerified bool
	EmailFound    bool
	RefreshToken  string
	IDToken       string
}

// Rinnova usa il refresh token di una sessione: se l'IdP lo accetta,
// l'utente esiste ancora e la sua sessione presso l'IdP è aperta; i gruppi
// arrivano dal nuovo ID token o dalla userinfo. ErrRinnovoRifiutato se l'IdP
// dice di no, ErrProvider se non risponde.
func (p *Provider) Rinnova(ctx context.Context, refreshToken, subject string) (Rinnovo, error) {
	prov, verifier, oc, err := p.load()
	if err != nil {
		return Rinnovo{}, err
	}
	ctx = p.ctx(ctx)
	tok, err := oc.TokenSource(ctx, &oauth2.Token{RefreshToken: refreshToken}).Token()
	if err != nil {
		var re *oauth2.RetrieveError
		if errors.As(err, &re) && re.Response != nil && re.Response.StatusCode >= 400 && re.Response.StatusCode < 500 {
			return Rinnovo{}, ErrRinnovoRifiutato
		}
		return Rinnovo{}, fmt.Errorf("%w: rinnovo: %v", ErrProvider, err)
	}
	out := Rinnovo{RefreshToken: tok.RefreshToken}
	var claims map[string]any
	if raw, _ := tok.Extra("id_token").(string); raw != "" {
		// Il nonce non c'è nel rinnovo (OIDC Core 12.2); firma, issuer,
		// audience e scadenza sì, e il subject deve essere lo stesso.
		idt, err := verifier.Verify(ctx, raw)
		if err != nil {
			return Rinnovo{}, fmt.Errorf("%w: ID token del rinnovo non valido: %v", ErrProvider, err)
		}
		if idt.Subject != subject {
			return Rinnovo{}, ErrRinnovoRifiutato
		}
		if err := idt.Claims(&claims); err != nil {
			return Rinnovo{}, fmt.Errorf("%w: claim dell'ID token: %v", ErrProvider, err)
		}
		out.IDToken = raw
	}
	out.Groups, out.GroupsFound = claimStrings(claims, p.cfg.RolesClaim)
	_, out.EmailFound = claims["email"]
	if !out.GroupsFound {
		if ui, err := prov.UserInfo(ctx, oauth2.StaticTokenSource(tok)); err == nil && ui.Subject == subject {
			var uc map[string]any
			if ui.Claims(&uc) == nil {
				out.Groups, out.GroupsFound = claimStrings(uc, p.cfg.RolesClaim)
				if !out.EmailFound {
					claims = uc
					_, out.EmailFound = uc["email"]
				}
			}
		}
	}
	if out.EmailFound {
		e := identityFrom("", subject, claims)
		out.Email, out.EmailVerified = e.Email, e.EmailVerified
	}
	return out, nil
}

// LogoutURL è la URL del logout presso l'IdP (end_session_endpoint della
// discovery) per chiudere anche la sessione dell'IdP, o "" se l'IdP non lo
// offre o la discovery non è riuscita. idTokenHint, se c'è, evita all'IdP di
// chiedere conferma.
func (p *Provider) LogoutURL(idTokenHint string) string {
	prov, _, _, err := p.load()
	if err != nil {
		return ""
	}
	var meta struct {
		EndSession string `json:"end_session_endpoint"`
	}
	if prov.Claims(&meta) != nil || meta.EndSession == "" {
		return ""
	}
	u, err := url.Parse(meta.EndSession)
	if err != nil || (u.Scheme != "https" && !p.cfg.InsecureIssuer) {
		return ""
	}
	q := u.Query()
	q.Set("client_id", p.cfg.ClientID)
	if p.cfg.PostLogoutRedirect != "" {
		q.Set("post_logout_redirect_uri", p.cfg.PostLogoutRedirect)
	}
	if idTokenHint != "" {
		q.Set("id_token_hint", idTokenHint)
	}
	u.RawQuery = q.Encode()
	return u.String()
}
