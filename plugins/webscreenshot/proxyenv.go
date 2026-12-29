package main

import (
	"errors"
	"net/url"
	"sync"
)

// ambienteSenzaProxy toglie le variabili di proxy ereditate.
func ambienteSenzaProxy(env []string) []string {
	out := env[:0:0]
	for _, kv := range env {
		switch nome, _, _ := cutUguale(kv); nome {
		case "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "all_proxy", "no_proxy":
			continue
		}
		out = append(out, kv)
	}
	return out
}

func cutUguale(s string) (string, string, bool) {
	for i := 0; i < len(s); i++ {
		if s[i] == '=' {
			return s[:i], s[i+1:], true
		}
	}
	return s, "", false
}

// credenzialiProxy estrae utente e token dalla URL del proxy netguard.
func credenzialiProxy(proxy string) (host, utente, token string, err error) {
	u, err := url.Parse(proxy)
	if err != nil || u.User == nil {
		return "", "", "", errors.New("URL del proxy netguard non valida")
	}
	pw, _ := u.User.Password()
	return u.Host, u.User.Username(), pw, nil
}

// bufferStderr tiene i primi max byte dello stderr del browser.
type bufferStderr struct {
	mu  sync.Mutex
	b   []byte
	max int
}

func (b *bufferStderr) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if spazio := b.max - len(b.b); spazio > 0 {
		if len(p) > spazio {
			b.b = append(b.b, p[:spazio]...)
		} else {
			b.b = append(b.b, p...)
		}
	}
	return len(p), nil
}

func (b *bufferStderr) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return string(b.b)
}
