package main

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"strings"

	"go-va-continous-scanner/plugins/segreti"
)

// preparaLogin valida la config di login e risolve i segreti, verificando per
// ognuno il legame nome->host (segreti.Legato). base e' la URL di partenza:
// l'host del login e' sempre quello. Ritorna (nil, nil) se non c'e' login.
//
// Un login verso un host NON legato DEVE fallire: qui si ritorna un errore e
// l'esecuzione non parte, invece di «provarci comunque».
func preparaLogin(cfg *loginConfig, base *url.URL) (*login, error) {
	if cfg.vuota() {
		return nil, nil
	}
	host := base.Hostname()
	if host == "" {
		return nil, fmt.Errorf("login: URL di partenza senza host")
	}
	l := &login{host: host}

	// Credenziali del proprietario (Basic/Digest). La password e' il segreto;
	// anche l'eventuale username si indica per nome di variabile e si lega
	// all'host, cosi' non c'e' un modo di dirottarlo.
	if n := strings.TrimSpace(cfg.PasswordEnv); n != "" {
		pw, err := segretoLegato("password_env", n, host)
		if err != nil {
			return nil, err
		}
		l.password = pw
		l.segreti = append(l.segreti, pw)
		if un := strings.TrimSpace(cfg.UsernameEnv); un != "" {
			u, err := segretoLegato("username_env", un, host)
			if err != nil {
				return nil, err
			}
			l.utente = u
		}
	} else if strings.TrimSpace(cfg.UsernameEnv) != "" {
		return nil, fmt.Errorf("login: username_env senza password_env")
	}

	// Sessione consegnata (cookie), legata all'host.
	if n := strings.TrimSpace(cfg.SessionEnv); n != "" {
		raw, err := segretoLegato("session_env", n, host)
		if err != nil {
			return nil, err
		}
		cookies, err := cookieDaSessione(raw, host)
		if err != nil {
			return nil, err
		}
		l.cookies = cookies
		for _, ck := range cookies {
			if ck.Valore != "" {
				l.segreti = append(l.segreti, ck.Valore)
			}
		}
	}

	// Token/header di bypass che l'app del cliente riconosce.
	if n := strings.TrimSpace(cfg.BypassValueEnv); n != "" {
		h := strings.TrimSpace(cfg.BypassHeader)
		if !nomeHeader.MatchString(h) {
			return nil, fmt.Errorf("login: bypass_header mancante o non valido (lettere, cifre e trattino, 1-64 caratteri)")
		}
		// L'header di bypass e' quello che riconosce l'app del cliente, non la
		// credenziale del proxy netguard: proxy-authorization non va presentato
		// al sito.
		if strings.EqualFold(h, "proxy-authorization") {
			return nil, fmt.Errorf("login: bypass_header non puo' essere proxy-authorization (e' la credenziale del proxy netguard, non del sito)")
		}
		v, err := segretoLegato("bypass_value_env", n, host)
		if err != nil {
			return nil, err
		}
		l.header = h
		l.valore = v
		l.segreti = append(l.segreti, v)
	} else if strings.TrimSpace(cfg.BypassHeader) != "" {
		return nil, fmt.Errorf("login: bypass_header senza bypass_value_env")
	}

	return l, nil
}

// segretoLegato legge il valore della variabile nome dopo aver verificato che
// sia legata all'host (segreti.Legato). Il controllo del legame viene PRIMA
// della lettura: un nome non legato fa fallire il login a prescindere dal
// valore. Il valore non compare mai negli errori.
func segretoLegato(campo, nome, host string) (string, error) {
	nome = strings.TrimSpace(nome)
	if nome == "" {
		return "", fmt.Errorf("%s mancante: indica il nome della variabile d'ambiente", campo)
	}
	// Chi incolla il valore al posto del nome non deve ritrovarlo nell'errore.
	if !segreti.NomeValido(nome) {
		return "", fmt.Errorf("%s deve essere il nome di una variabile d'ambiente, non il suo valore", campo)
	}
	if err := segreti.Legato(nome, host); err != nil {
		return "", fmt.Errorf("login verso %q negato (%s): %w", host, campo, err)
	}
	v := strings.TrimSpace(os.Getenv(nome))
	if v == "" {
		return "", fmt.Errorf("variabile %s vuota o non autorizzata in PLUGIN_ENV_ALLOW (%s)", nome, campo)
	}
	if strings.ContainsAny(v, "\r\n\x00") {
		return "", fmt.Errorf("la variabile %s contiene caratteri non ammessi (%s)", nome, campo)
	}
	return v, nil
}

// cookieDaSessione legge i cookie di una sessione consegnata e tiene solo
// quelli consegnabili all'host di partenza: un cookie per un altro dominio si
// scarta (non si manda la sessione del cliente a un host diverso).
func cookieDaSessione(raw, host string) ([]cookieSessione, error) {
	var s sessioneConsegnata
	if err := json.Unmarshal([]byte(raw), &s); err != nil {
		return nil, fmt.Errorf("session_env non e' un JSON valido {\"cookies\":[...]}")
	}
	if len(s.Cookies) == 0 {
		return nil, fmt.Errorf("session_env non contiene cookie")
	}
	out := make([]cookieSessione, 0, len(s.Cookies))
	for _, ck := range s.Cookies {
		if strings.TrimSpace(ck.Nome) == "" {
			continue
		}
		dom := strings.TrimSpace(ck.Dominio)
		if dom == "" {
			dom = host
		}
		if !dominioConsegnabile(dom, host) {
			return nil, fmt.Errorf("session_env: il cookie %q e' per un dominio diverso dall'host di partenza (%s): la sessione e' legata all'host", ck.Nome, host)
		}
		ck.Dominio = dom
		if strings.TrimSpace(ck.Percorso) == "" {
			ck.Percorso = "/"
		}
		out = append(out, ck)
		if len(out) >= maxCookieSessione {
			break
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("session_env non contiene cookie validi per l'host di partenza")
	}
	return out, nil
}

// dominioConsegnabile dice se un cookie con quel dominio arriva all'host di
// partenza: stesso host, oppure un dominio padre (il cookie .example.com vale
// per app.example.com). Non si accetta un dominio figlio o estraneo.
func dominioConsegnabile(dominio, host string) bool {
	d := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(dominio), "."))
	h := strings.ToLower(strings.TrimSpace(host))
	if d == "" || h == "" {
		return false
	}
	return d == h || strings.HasSuffix(h, "."+d)
}
