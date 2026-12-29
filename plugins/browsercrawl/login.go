package main

// Login host-bound e handoff con interazione umana (vedi
// docs/DESIGN-AUDIT-PRODOTTO.md §4.3 e §2.6). Due vie, in ordine, per entrare
// nell'area autenticata di una piattaforma del cliente, SENZA mai sconfiggere
// un CAPTCHA:
//
//  1. Sessione o credenziale fornita dal cliente (preferita). Tre forme, tutte
//     legate all'host come un segreto (segreti.Legato):
//       - credenziali del proprietario (HTTP Basic/Digest) via la risposta
//         ProvideCredentials all'evento CDP Fetch.authRequired, come
//         web-screenshot per il proxy ma qui per il SITO, e solo se il nome
//         della variabile e' legato all'host di partenza;
//       - una sessione gia' autenticata consegnata dal cliente (cookie), che
//         il plugin installa nel browser context prima di navigare: ogni
//         cookie deve essere consegnabile all'host di partenza;
//       - un token/header di bypass che la *sua* app riconosce: il plugin lo
//         presenta soltanto (lo aggiunge alle richieste verso l'host di
//         partenza), e' l'app del cliente a decidere di saltare il CAPTCHA.
//     Un login verso un host NON legato deve fallire, non «provarci comunque»:
//     preparaLogin ritorna un errore e l'esecuzione si ferma. La credenziale
//     del proxy netguard e' tutt'altra cosa da una credenziale di login.
//
//  2. Alert «serve interazione umana». Se dopo tutto resta un CAPTCHA/MFA dal
//     vivo, il plugin NON prova a risolverlo (niente servizi di solving,
//     niente OCR/ML sul challenge, niente harvesting di token): emette un
//     finding dedicato (kind "serve-interazione-umana") con la URL e cosa
//     serve, e chiude quel ramo del crawl. Un umano del cliente risolve
//     login/CAPTCHA/MFA e ri-consegna la sessione (handoff, host-bound come un
//     segreto), poi il run riprende.
//
// I valori dei segreti (password, token di bypass, valori dei cookie) non
// finiscono MAI in un finding o in un log: si tengono solo per mascherarli
// negli errori e negli avvisi, come gia' si fa per il token del proxy.

import (
	"regexp"
	"strings"
)

// maxAuthSito limita i tentativi di ProvideCredentials verso il sito: dopo
// qualche rifiuto si smette, invece di insistere (come per il proxy).
const maxAuthSito = 3

// maxCookieSessione e' il tetto ai cookie di una sessione consegnata.
const maxCookieSessione = 50

// loginConfig e' la parte "login" della config del nodo. Tutti i segreti si
// indicano per NOME di variabile d'ambiente (mai il valore), e devono essere
// legati all'host di partenza in PLUGIN_SECRET_HOSTS.
type loginConfig struct {
	// UsernameEnv/PasswordEnv: credenziali HTTP Basic/Digest del proprietario.
	UsernameEnv string `json:"username_env"`
	PasswordEnv string `json:"password_env"`
	// SessionEnv: variabile con una sessione gia' autenticata consegnata dal
	// cliente, JSON {"cookies":[{name,value,domain,path,secure,httpOnly}]}.
	SessionEnv string `json:"session_env"`
	// BypassHeader/BypassValueEnv: header e valore di un token di bypass che
	// l'app del cliente riconosce (lo si presenta soltanto).
	BypassHeader   string `json:"bypass_header"`
	BypassValueEnv string `json:"bypass_value_env"`
}

func (c *loginConfig) vuota() bool {
	return c == nil || (strings.TrimSpace(c.UsernameEnv) == "" && strings.TrimSpace(c.PasswordEnv) == "" &&
		strings.TrimSpace(c.SessionEnv) == "" && strings.TrimSpace(c.BypassValueEnv) == "")
}

// cookieSessione e' un cookie di una sessione consegnata dal cliente.
type cookieSessione struct {
	Nome     string `json:"name"`
	Valore   string `json:"value"`
	Dominio  string `json:"domain"`
	Percorso string `json:"path"`
	Secure   bool   `json:"secure"`
	HttpOnly bool   `json:"httpOnly"`
}

type sessioneConsegnata struct {
	Cookies []cookieSessione `json:"cookies"`
}

// login e' la config di login validata e risolta (valori gia' letti e legame
// host verificato), pronta per il navigatore.
type login struct {
	host string
	// Credenziali HTTP Basic/Digest del proprietario (vuote = non usarle).
	utente   string
	password string
	// Sessione consegnata: cookie da installare prima di navigare.
	cookies []cookieSessione
	// Token di bypass che l'app del cliente riconosce (lo si presenta soltanto).
	header string
	valore string
	// segreti sono i valori da oscurare in errori, avvisi e finding.
	segreti []string
}

// haCredenziali dice se c'e' una credenziale di login da offrire al sito.
func (l *login) haCredenziali() bool { return l != nil && l.password != "" }

// haBypass dice se c'e' un header di bypass da presentare.
func (l *login) haBypass() bool { return l != nil && l.header != "" && l.valore != "" }

var nomeHeader = regexp.MustCompile(`^[A-Za-z0-9-]{1,64}$`)
