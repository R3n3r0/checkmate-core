package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"

	"go-va-continous-scanner/plugincontract"
)

// --- utilità di test --------------------------------------------------------

// contatore conta le richieste HTTP a un server e tiene l'ultima query.
type contatore struct {
	mu    sync.Mutex
	n     int
	query string
	path  string
}

func (c *contatore) segna(r *http.Request) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.n++
	c.query = r.URL.RawQuery
	c.path = r.URL.Path
}

func (c *contatore) colpi() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.n
}

// serverHTTP è un bersaglio HTTP finto: header configurabili e rieco del
// parametro pocverify nel corpo.
func serverHTTP(t *testing.T, reg *contatore, header map[string]string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reg.segna(r)
		for k, v := range header {
			w.Header().Set(k, v)
		}
		if m := r.URL.Query().Get("pocverify"); m != "" {
			io.WriteString(w, "eco del parametro: "+m)
			return
		}
		io.WriteString(w, "ok")
	}))
	t.Cleanup(srv.Close)
	return srv
}

// fintoAnthropic risponde con un tool_use suggerisci_poc che porta inputJSON.
func fintoAnthropic(t *testing.T, reg *contatore, inputJSON string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reg.segna(r)
		if r.URL.Path != "/v1/messages" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"id":"msg_1","type":"message","role":"assistant","model":"claude-test",
 "content":[{"type":"tool_use","id":"tu_1","name":"suggerisci_poc","input":`+inputJSON+`}],
 "stop_reason":"tool_use","stop_sequence":null,"usage":{"input_tokens":10,"output_tokens":10}}`)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// ascoltaX11 apre un listener su 127.0.0.1 su una porta 6000+N libera e serve
// una risposta di connection setup con l'esito indicato (0 rifiutata, 1
// accettata). Ritorna il display N.
func ascoltaX11(t *testing.T, esito byte, motivo string) int {
	t.Helper()
	for n := 0; n <= 63; n++ {
		ln, err := net.Listen("tcp", "127.0.0.1:"+strconv.Itoa(6000+n))
		if err != nil {
			continue
		}
		t.Cleanup(func() { ln.Close() })
		go func() {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			defer conn.Close()
			var setup [12]byte
			if _, err := io.ReadFull(conn, setup[:]); err != nil {
				return
			}
			r := []byte(motivo)
			pad := (4 - len(r)%4) % 4
			dati := append(r, make([]byte, pad)...)
			var h [8]byte
			h[0] = esito
			if esito == 0 {
				h[1] = byte(len(r))
			}
			binary.LittleEndian.PutUint16(h[2:4], 11)
			binary.LittleEndian.PutUint16(h[4:6], 0)
			binary.LittleEndian.PutUint16(h[6:8], uint16(len(dati)/4))
			conn.Write(h[:])
			conn.Write(dati)
		}()
		return n
	}
	t.Skip("nessuna porta X11 6000-6063 libera")
	return 0
}

func esegui(t *testing.T, cfg string, fs []plugincontract.Finding) (plugincontract.Output, error) {
	t.Helper()
	return pocVerify{}.Execute(context.Background(), plugincontract.Input{
		Config: json.RawMessage(cfg),
		Data:   map[string]any{"findings": plugincontract.FindingsData(fs)},
	})
}

func findingEmessi(t *testing.T, out plugincontract.Output) []map[string]any {
	t.Helper()
	raw, ok := out.Data["findings"].([]any)
	if !ok {
		t.Fatalf("uscita findings assente o del tipo sbagliato: %T", out.Data["findings"])
	}
	var fs []map[string]any
	for _, v := range raw {
		fs = append(fs, v.(map[string]any))
	}
	return fs
}

func evidenza(f map[string]any) map[string]any { return f["evidence"].(map[string]any) }

// --- piccoli aiuti ----------------------------------------------------------

func atoi(s string) int { n, _ := strconv.Atoi(s); return n }

// portaChiusa ritorna una porta loopback senza nessuno in ascolto (rifiuto
// immediato della connessione).
func portaChiusa(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, porta, _ := net.SplitHostPort(ln.Addr().String())
	ln.Close()
	return atoi(porta)
}

func url_query(raw, chiave string) (string, bool) {
	for _, p := range strings.Split(raw, "&") {
		kv := strings.SplitN(p, "=", 2)
		if kv[0] == chiave && len(kv) == 2 {
			return kv[1], true
		}
	}
	return "", false
}
