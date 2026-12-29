package main

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"go-va-continous-scanner/plugincontract"
)

// servizioFinto ascolta su una porta di loopback. Manda i segmenti indicati
// (con una pausa fra l'uno e l'altro), oppure, se http e' vero, tace finche'
// non riceve una richiesta e risponde come un server web. Registra cio' che
// riceve.
type servizioFinto struct {
	segmenti [][]byte
	http     string // risposta alla richiesta; vuota = nessuna

	mu       sync.Mutex
	ricevuto []byte
}

func (s *servizioFinto) letto() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return string(s.ricevuto)
}

func avvia(t *testing.T, s *servizioFinto) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				c.SetDeadline(time.Now().Add(5 * time.Second))
				for i, seg := range s.segmenti {
					if i > 0 {
						time.Sleep(50 * time.Millisecond)
					}
					c.Write(seg)
				}
				buf := make([]byte, 4096)
				for {
					n, err := c.Read(buf)
					s.mu.Lock()
					s.ricevuto = append(s.ricevuto, buf[:n]...)
					s.mu.Unlock()
					if err != nil {
						return
					}
					if s.http != "" && strings.Contains(string(buf[:n]), "\r\n\r\n") {
						io.WriteString(c, s.http)
						return
					}
				}
			}()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func portaChiusa(t *testing.T) int {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	p := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	return p
}

func esegui(t *testing.T, cfg map[string]any, dati map[string]any) (plugincontract.Output, error) {
	t.Helper()
	b, _ := json.Marshal(cfg)
	out, err := bannergrab{}.Execute(context.Background(), plugincontract.Input{Config: b, Data: dati})
	if err != nil {
		return out, err
	}
	raw, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	var back plugincontract.Output
	json.Unmarshal(raw, &back)
	return back, nil
}

func findings(t *testing.T, out plugincontract.Output) (map[string]map[string]any, bool) {
	t.Helper()
	v, ok := out.Data[plugincontract.FindingsPort]
	if !ok {
		return nil, false
	}
	m := map[string]map[string]any{}
	for _, x := range v.([]any) {
		f := x.(map[string]any)
		if f["kind"] != "service-banner" || f["asset"] != "127.0.0.1" || f["severity"] != "info" {
			t.Errorf("finding inatteso: %v", f)
		}
		m[f["key"].(string)] = f
	}
	return m, true
}

func perPorta(out plugincontract.Output) map[int]map[string]any {
	m := map[int]map[string]any{}
	for _, x := range out.Data["services"].([]any) {
		s := x.(map[string]any)
		m[int(s["port"].(float64))] = s
	}
	return m
}

func itoa(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}

var handshakeMySQL = append([]byte{0x4a, 0, 0, 0, 0x0a}, append([]byte("8.0.36-0ubuntu0.22.04.1"), 0, 1, 2, 3, 4)...)
