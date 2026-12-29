package test

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// fakeIdP è un identity provider OIDC in-process: discovery, JWKS, authorize
// e token endpoint, con ID token firmati RS256 da una chiave generata.
type fakeIdP struct {
	t   *testing.T
	srv *httptest.Server
	key *rsa.PrivateKey

	mu    sync.Mutex
	codes map[string]grant
	// Per il prossimo authorize: claim dell'utente e, se non vuoto, un nonce
	// sbagliato da mettere nell'ID token.
	claims   map[string]any
	badNonce string
	// utenti sono i claim di oggi per subject (setUser), che il rinnovo
	// rilegge; refresh i refresh token validi, ruotati a ogni rinnovo.
	utenti  map[string]map[string]any
	refresh map[string]string
	rinnovi int
}

type grant struct {
	nonce, challenge, clientID string
	claims                     map[string]any
}

const idpClient = "checkmate-test"

func newFakeIdP(t *testing.T) *fakeIdP {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	f := &fakeIdP{t: t, key: key, codes: map[string]grant{}, utenti: map[string]map[string]any{}, refresh: map[string]string{}}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]any{
			"issuer":                                f.srv.URL,
			"authorization_endpoint":                f.srv.URL + "/authorize",
			"token_endpoint":                        f.srv.URL + "/token",
			"jwks_uri":                              f.srv.URL + "/jwks",
			"userinfo_endpoint":                     f.srv.URL + "/userinfo",
			"response_types_supported":              []string{"code"},
			"subject_types_supported":               []string{"public"},
			"id_token_signing_alg_values_supported": []string{"RS256"},
			"code_challenge_methods_supported":      []string{"S256"},
			"end_session_endpoint":                  f.srv.URL + "/logout",
		})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]any{"keys": []map[string]any{{
			"kty": "RSA", "kid": "k1", "use": "sig", "alg": "RS256",
			"n": b64(key.N.Bytes()), "e": b64(big.NewInt(int64(key.E)).Bytes()),
		}}})
	})
	mux.HandleFunc("/authorize", f.authorize)
	mux.HandleFunc("/token", f.token)
	mux.HandleFunc("/userinfo", func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "non usata", http.StatusUnauthorized)
	})
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	return f
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func (f *fakeIdP) authorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if q.Get("response_type") != "code" || q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" ||
		q.Get("nonce") == "" || q.Get("state") == "" || !strings.Contains(q.Get("scope"), "openid") {
		http.Error(w, "authorize senza PKCE, nonce o state", http.StatusBadRequest)
		return
	}
	f.mu.Lock()
	nonce := q.Get("nonce")
	if f.badNonce != "" {
		nonce = f.badNonce
	}
	code := fmt.Sprintf("code-%d", time.Now().UnixNano())
	f.codes[code] = grant{nonce: nonce, challenge: q.Get("code_challenge"), clientID: q.Get("client_id"), claims: f.claims}
	f.mu.Unlock()
	http.Redirect(w, r, q.Get("redirect_uri")+"?code="+url.QueryEscape(code)+"&state="+url.QueryEscape(q.Get("state")), http.StatusFound)
}

func (f *fakeIdP) token(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	if r.PostForm.Get("grant_type") == "refresh_token" {
		f.rinnova(w, r)
		return
	}
	f.mu.Lock()
	g, ok := f.codes[r.PostForm.Get("code")]
	delete(f.codes, r.PostForm.Get("code"))
	f.mu.Unlock()
	sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
	user, pass, _ := r.BasicAuth()
	if user == "" {
		user, pass = r.PostForm.Get("client_id"), r.PostForm.Get("client_secret")
	}
	if !ok || b64(sum[:]) != g.challenge || user != idpClient || pass != "segreto" {
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, map[string]string{"error": "invalid_grant"})
		return
	}
	now := time.Now()
	claims := map[string]any{"iss": f.srv.URL, "aud": idpClient, "iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(), "nonce": g.nonce}
	for k, v := range g.claims {
		claims[k] = v
	}
	sub, _ := claims["sub"].(string)
	rt := fmt.Sprintf("rt-%d", time.Now().UnixNano())
	f.mu.Lock()
	f.refresh[rt] = sub
	f.mu.Unlock()
	writeJSON(w, map[string]any{"access_token": "at", "token_type": "Bearer", "expires_in": 300, "id_token": f.sign(claims), "refresh_token": rt})
}

// rinnova risponde al grant refresh_token con i claim di oggi dell'utente
// (senza nonce) e un refresh token nuovo; quello vecchio non vale più.
func (f *fakeIdP) rinnova(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	rt := r.PostForm.Get("refresh_token")
	sub, ok := f.refresh[rt]
	delete(f.refresh, rt)
	user, pass, _ := r.BasicAuth()
	if user == "" {
		user, pass = r.PostForm.Get("client_id"), r.PostForm.Get("client_secret")
	}
	attuali := f.utenti[sub]
	if !ok || attuali == nil || user != idpClient || pass != "segreto" {
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, map[string]string{"error": "invalid_grant"})
		return
	}
	f.rinnovi++
	now := time.Now()
	claims := map[string]any{"iss": f.srv.URL, "aud": idpClient, "iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix()}
	for k, v := range attuali {
		claims[k] = v
	}
	nuovo := fmt.Sprintf("rt-%d", now.UnixNano())
	f.refresh[nuovo] = sub
	writeJSON(w, map[string]any{"access_token": "at2", "token_type": "Bearer", "expires_in": 300, "id_token": f.sign(claims), "refresh_token": nuovo})
}

// disabilita toglie l'utente all'IdP: i suoi rinnovi falliscono.
func (f *fakeIdP) disabilita(sub string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.utenti, sub)
}

func (f *fakeIdP) sign(claims map[string]any) string {
	h, _ := json.Marshal(map[string]string{"alg": "RS256", "kid": "k1", "typ": "JWT"})
	p, _ := json.Marshal(claims)
	input := b64(h) + "." + b64(p)
	sum := sha256.Sum256([]byte(input))
	sig, err := rsa.SignPKCS1v15(rand.Reader, f.key, crypto.SHA256, sum[:])
	require.NoError(f.t, err)
	return input + "." + b64(sig)
}

// setUser fissa l'utente del prossimo login.
func (f *fakeIdP) setUser(sub, email string, groups ...string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	g := make([]any, len(groups))
	for i, s := range groups {
		g[i] = s
	}
	f.claims = map[string]any{"sub": sub, "email": email, "email_verified": true, "name": "Utente " + sub, "groups": g}
	f.utenti[sub] = f.claims
}
