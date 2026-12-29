package main

import (
	"bufio"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// --- server TCP finti ----------------------------------------------------

// avviaTCP accetta connessioni e le passa a gestisci. Ritorna la porta.
func avviaTCP(t *testing.T, gestisci func(c net.Conn)) int {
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
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				gestisci(c)
			}()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

// portaChiusa ritorna una porta su cui nessuno ascolta.
func portaChiusa(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	return p
}

// comandiRedis legge comandi RESP (array di bulk string).
func comandoRedis(r *bufio.Reader) ([]string, error) {
	riga, err := leggiRiga(r)
	if err != nil {
		return nil, err
	}
	n, _ := strconv.Atoi(strings.TrimPrefix(riga, "*"))
	var out []string
	for i := 0; i < n; i++ {
		if _, err := leggiRiga(r); err != nil {
			return nil, err
		}
		s, err := leggiRiga(r)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, nil
}

type redisFinto struct {
	mu       sync.Mutex
	comandi  []string
	risposta string // risposta a PING; "" = +PONG
}

func (f *redisFinto) gestisci(c net.Conn) {
	r := bufio.NewReader(c)
	for {
		cmd, err := comandoRedis(r)
		if err != nil {
			return
		}
		f.mu.Lock()
		f.comandi = append(f.comandi, strings.Join(cmd, " "))
		f.mu.Unlock()
		switch strings.ToUpper(cmd[0]) {
		case "PING":
			if f.risposta != "" {
				io.WriteString(c, f.risposta+"\r\n")
				continue
			}
			io.WriteString(c, "+PONG\r\n")
		case "INFO":
			info := "# Server\r\nredis_version:7.2.4\r\nredis_mode:standalone\r\nos:Linux 6.1 x86_64\r\n"
			io.WriteString(c, "$"+strconv.Itoa(len(info))+"\r\n"+info+"\r\n")
		default:
			io.WriteString(c, "-ERR comando non previsto\r\n")
		}
	}
}

func memcachedFinto(risposta string) func(c net.Conn) {
	return func(c net.Conn) {
		r := bufio.NewReader(c)
		riga, err := leggiRiga(r)
		if err != nil || riga != "stats" {
			io.WriteString(c, "ERROR\r\n")
			return
		}
		if risposta != "" {
			io.WriteString(c, risposta+"\r\n")
			return
		}
		io.WriteString(c, "STAT pid 1\r\nSTAT version 1.6.21\r\nSTAT curr_items 42\r\nEND\r\n")
	}
}
