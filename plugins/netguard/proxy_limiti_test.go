package netguard

import (
	"bufio"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"testing"
	"time"
)

// Oltre il tetto di connessioni il proxy risponde 503 invece di accodare.
func TestProxyTettoConnessioni(t *testing.T) {
	t.Setenv(EnvBloccaPrivati, "")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go io.Copy(io.Discard, c)
		}
	}()
	p := avvia(t, OpzioniProxy{MaxConnessioni: 1})
	auth := "Basic " + base64.StdEncoding.EncodeToString([]byte("checkmate:"+p.token))
	apri := func() (*http.Response, net.Conn) {
		conn, err := net.Dial("tcp", p.Indirizzo())
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: %s\r\n\r\n", ln.Addr(), ln.Addr(), auth)
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			t.Fatal(err)
		}
		return resp, conn
	}
	r1, c1 := apri()
	defer c1.Close()
	if r1.StatusCode != http.StatusOK {
		t.Fatalf("primo tunnel: %d", r1.StatusCode)
	}
	r2, c2 := apri()
	c2.Close()
	if r2.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("secondo tunnel: %d, atteso 503", r2.StatusCode)
	}
}

// Close chiude anche i tunnel aperti: a fine esecuzione del plugin nulla
// resta in piedi.
func TestProxyCloseChiudeITunnel(t *testing.T) {
	t.Setenv(EnvBloccaPrivati, "")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err == nil {
			io.Copy(io.Discard, c)
		}
	}()
	p, err := AvviaProxy(OpzioniProxy{})
	if err != nil {
		t.Fatal(err)
	}
	conn, err := net.Dial("tcp", p.Indirizzo())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	auth := base64.StdEncoding.EncodeToString([]byte("checkmate:" + p.token))
	fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: Basic %s\r\n\r\n", ln.Addr(), ln.Addr(), auth)
	br := bufio.NewReader(conn)
	if resp, err := http.ReadResponse(br, nil); err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("tunnel non aperto: %v", err)
	}
	fatto := make(chan struct{})
	go func() { p.Close(); close(fatto) }()
	select {
	case <-fatto:
	case <-time.After(5 * time.Second):
		t.Fatal("Close non ritorna con un tunnel aperto")
	}
	conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, err = br.ReadByte()
	var ne net.Error
	if err == nil || (errors.As(err, &ne) && ne.Timeout()) {
		t.Fatalf("il tunnel e' rimasto aperto: %v", err)
	}
	if _, err := net.Dial("tcp", p.Indirizzo()); err == nil {
		t.Fatal("il proxy accetta ancora connessioni dopo Close")
	}
}
