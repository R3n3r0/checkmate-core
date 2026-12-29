package eol

import (
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
)

const nginxJSON = `{"schema_version":"1.2.1","result":{"name":"nginx","aliases":[],"label":"nginx\u0007","releases":[
	{"name":"1.27","label":"1.27","releaseDate":"2024-05-28","isLts":false,"isEol":true,"eolFrom":"2025-06-24","isMaintained":false,"latest":{"name":"1.27.5"}},
	{"name":"1.26","label":"1.26","releaseDate":"2024-04-23","isEol":true,"eolFrom":"2025-04-23","isMaintained":false,"latest":{"name":"1.26.3"}},
	{"name":"1.2","label":"1.2","releaseDate":"2012-04-23","isEol":true,"eolFrom":"non-una-data","latest":null}]}}`

const goJSON = `{"result":{"name":"go","aliases":["golang"],"label":"Go","releases":[{"name":"1.25","isEol":false,"eolFrom":null,"isMaintained":true}]}}`

const windowsJSON = `{"result":{"name":"windows-server","aliases":["windowsserver"],"label":"Microsoft Windows Server","releases":[
	{"name":"2025","isLts":true,"isEol":false,"eolFrom":"2034-11-14","isMaintained":true},
	{"name":"2012-r2","isEol":true,"eolFrom":"2023-10-10","eoesFrom":"2026-10-13","isMaintained":false},
	{"name":"2012","isEol":true,"eolFrom":"2023-10-10","eoesFrom":"2026-10-13"}]}}`

type fonteTest struct {
	srv    *httptest.Server
	mu     sync.Mutex
	visite map[string]int
	guasta bool
}

func nuovaFonte(t *testing.T) *fonteTest {
	t.Helper()
	f := &fonteTest{visite: map[string]int{}}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.visite[r.URL.Path]++
		guasta := f.guasta
		f.mu.Unlock()
		if guasta {
			http.Error(w, "no", http.StatusBadGateway)
			return
		}
		switch r.URL.Path {
		case "/api/v1/products/nginx":
			w.Write([]byte(nginxJSON))
		case "/api/v1/products/linguaggio-go":
			// Alias non nella tabella: redirect verso lo slug canonico.
			http.Redirect(w, r, "/api/v1/products/go/", http.StatusMovedPermanently)
		case "/api/v1/products/go/":
			w.Write([]byte(goJSON))
		case "/api/v1/products/windows-server":
			w.Write([]byte(windowsJSON))
		case "/api/v1/products/fuga":
			http.Redirect(w, r, "/altro/percorso", http.StatusMovedPermanently)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(f.srv.Close)
	t.Setenv(EnvURL, f.srv.URL+"/api/v1")
	t.Setenv("NETGUARD_BLOCK_PRIVATE", "")
	Azzera()
	t.Cleanup(Azzera)
	return f
}

func (f *fonteTest) quante(p string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.visite[p]
}
