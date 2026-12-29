package httpcore

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
)

// lettoreTronco restituisce i suoi byte e poi ErrUnexpectedEOF, come un server
// che chiude la connessione a meta' del corpo.
type lettoreTronco struct {
	dati []byte
	i    int
}

func (l *lettoreTronco) Read(p []byte) (int, error) {
	if l.i >= len(l.dati) {
		return 0, io.ErrUnexpectedEOF
	}
	n := copy(p, l.dati[l.i:])
	l.i += n
	return n, nil
}

func TestLeggiCorpoTolleraTroncamento(t *testing.T) {
	// Senza tolleranza, un corpo chiuso a meta' e' un errore.
	if _, _, _, err := leggiCorpo(&lettoreTronco{dati: []byte("<html>parziale")}, 1024, false); err == nil {
		t.Fatalf("senza tolleranza un troncamento deve essere errore")
	}
	// Con tolleranza, si tiene la parte letta.
	dati, troncata, n, err := leggiCorpo(&lettoreTronco{dati: []byte("<html>parziale")}, 1024, true)
	if err != nil {
		t.Fatalf("con tolleranza non deve essere errore: %v", err)
	}
	if string(dati) != "<html>parziale" || troncata || n != int64(len(dati)) {
		t.Fatalf("corpo = %q troncata=%v n=%d", dati, troncata, n)
	}
}

func TestFetchPaginaCorpoETipo(t *testing.T) {
	srv, pool := serverTLS(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Add("Set-Cookie", "a=1")
		_, _ = w.Write([]byte("<html>ciao</html>"))
	})
	c := clientPer(pool, Options{})
	r, err := c.FetchPagina(context.Background(), srv.URL, 0)
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if r.Status != 200 {
		t.Fatalf("status = %d", r.Status)
	}
	if r.Type != "text/html" {
		t.Fatalf("type = %q", r.Type)
	}
	if string(r.Body) != "<html>ciao</html>" {
		t.Fatalf("corpo = %q", r.Body)
	}
	if r.Troncata {
		t.Fatalf("non doveva essere troncata")
	}
	if r.Byte != int64(len(r.Body)) {
		t.Fatalf("byte = %d, corpo %d", r.Byte, len(r.Body))
	}
	if len(r.Cookie) != 1 || r.Cookie[0] != "a=1" {
		t.Fatalf("cookie = %v", r.Cookie)
	}
}

func TestFetchTroncamentoCorpo(t *testing.T) {
	grande := strings.Repeat("x", 5000)
	srv, pool := serverTLS(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(grande))
	})
	c := clientPer(pool, Options{})
	r, err := c.FetchPagina(context.Background(), srv.URL, 1000)
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if !r.Troncata {
		t.Fatalf("doveva essere troncata")
	}
	if r.Byte != 1000 || len(r.Body) != 1000 {
		t.Fatalf("byte = %d len = %d, atteso 1000", r.Byte, len(r.Body))
	}
}

func TestFetch429Rallenta(t *testing.T) {
	srv, pool := serverTLS(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte("slow down"))
	})
	c := clientPer(pool, Options{})
	r, err := c.FetchPagina(context.Background(), srv.URL, 0)
	if !errors.Is(err, ErrRallenta) {
		t.Fatalf("err = %v, atteso ErrRallenta", err)
	}
	if r == nil || !r.Rallenta || r.Status != 429 {
		t.Fatalf("risposta = %+v", r)
	}
}

func TestFetch503Rallenta(t *testing.T) {
	srv, pool := serverTLS(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	})
	c := clientPer(pool, Options{})
	r, err := c.FetchPagina(context.Background(), srv.URL, 0)
	if !errors.Is(err, ErrRallenta) || r == nil || !r.Rallenta {
		t.Fatalf("atteso Rallenta, r=%+v err=%v", r, err)
	}
}

func TestFetchAcceptTypeSaltaCorpo(t *testing.T) {
	srv, pool := serverTLS(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write([]byte("binario"))
	})
	c := clientPer(pool, Options{})
	r, err := c.Fetch(context.Background(), Request{
		Method:     http.MethodGet,
		URL:        srv.URL,
		AcceptType: func(mt string) bool { return strings.HasPrefix(mt, "text/") },
	})
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if len(r.Body) != 0 || r.Byte != 0 {
		t.Fatalf("il corpo doveva essere saltato, byte=%d", r.Byte)
	}
}

func TestFetchHeadLunghezzaDichiarata(t *testing.T) {
	srv, pool := serverTLS(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", "4096")
		w.Header().Set("Content-Type", "application/octet-stream")
		w.WriteHeader(http.StatusOK)
	})
	c := clientPer(pool, Options{})
	r, err := c.Fetch(context.Background(), Request{Method: http.MethodHead, URL: srv.URL})
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if r.Lunghezza != 4096 {
		t.Fatalf("lunghezza = %d, atteso 4096", r.Lunghezza)
	}
	if len(r.Body) != 0 {
		t.Fatalf("HEAD non deve avere corpo, byte=%d", len(r.Body))
	}
}

func TestFetchUserAgentDiDefault(t *testing.T) {
	var visto string
	srv, pool := serverTLS(t, func(w http.ResponseWriter, req *http.Request) {
		visto = req.Header.Get("User-Agent")
		_, _ = w.Write([]byte("ok"))
	})
	c := clientPer(pool, Options{UserAgent: "prova-ua/9"})
	if _, err := c.FetchPagina(context.Background(), srv.URL, 0); err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if visto != "prova-ua/9" {
		t.Fatalf("user-agent = %q", visto)
	}
}
