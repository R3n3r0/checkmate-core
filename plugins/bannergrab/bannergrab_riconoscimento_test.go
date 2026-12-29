package main

import (
	"strings"
	"testing"
)

func TestRiconosci(t *testing.T) {
	casi := []struct {
		banner string
		porta  int
		atteso [3]string
	}{
		{"SSH-2.0-dropbear_2022.83\r\n", 22, [3]string{"ssh", "Dropbear sshd", "2022.83"}},
		{"SSH-1.99-Cisco-1.25\r\n", 22, [3]string{"ssh", "Cisco-1.25", ""}},
		{"220 mx.test ESMTP Postfix (Debian/GNU)\r\n", 25, [3]string{"smtp", "Postfix smtpd", ""}},
		{"220 host Microsoft ESMTP MAIL Service, Version: 10.0.17763.1 ready\r\n", 25, [3]string{"smtp", "Microsoft Exchange smtpd", "10.0.17763.1"}},
		{"220 ProFTPD 1.3.5e Server (Debian)\r\n", 21, [3]string{"ftp", "ProFTPD", "1.3.5e"}},
		{"220---------- Welcome to Pure-FTPd [privsep] ----------\r\n", 21, [3]string{"ftp", "Pure-FTPd", ""}},
		{"220 pronto\r\n", 21, [3]string{"ftp", "", ""}},
		{"220 pronto\r\n", 2525, [3]string{"", "", ""}},
		{"* OK [CAPABILITY IMAP4rev1] Dovecot ready.\r\n", 143, [3]string{"imap", "Dovecot imapd", ""}},
		{"-DENIED Redis is running in protected mode\r\n", 6379, [3]string{"redis", "Redis key-value store", ""}},
		{"HTTP/1.1 200 OK\r\nServer: Microsoft-IIS/10.0\r\n\r\n", 80, [3]string{"http", "Microsoft IIS httpd", "10.0"}},
		{"HTTP/1.1 200 OK\r\nserver: lighttpd/1.4.69\r\n\r\n", 80, [3]string{"http", "lighttpd", "1.4.69"}},
		{"HTTP/1.1 404 Not Found\r\n\r\n", 80, [3]string{"http", "", ""}},
		{"\xff\xfb\x01\xff\xfb\x03login: ", 23, [3]string{"", "", ""}},
	}
	for _, c := range casi {
		s, p, v, b := Riconosci([]byte(c.banner), c.porta)
		if [3]string{s, p, v} != c.atteso {
			t.Errorf("%q: %q %q %q, atteso %v", c.banner, s, p, v, c.atteso)
		}
		if strings.ContainsAny(b, "\r\n\x00\xff") {
			t.Errorf("%q: banner non ripulito %q", c.banner, b)
		}
	}
	maria := append([]byte{0x5b, 0, 0, 0, 0x0a}, append([]byte("5.5.5-10.11.6-MariaDB-0+deb12u1"), 0, 9)...)
	if s, p, v, _ := Riconosci(maria, 3306); s != "mysql" || p != "MariaDB" || v != "10.11.6" {
		t.Errorf("mariadb: %s %s %s", s, p, v)
	}
	errore := append([]byte{0x45, 0, 0, 0, 0xff, 0x6a, 0x04}, []byte("Host '10.0.0.9' is not allowed to connect to this MySQL server")...)
	if s, _, _, b := Riconosci(errore, 3306); s != "mysql" || !strings.Contains(b, "not allowed") {
		t.Errorf("errore mysql: %s %s", s, b)
	}
	if s, _, _, _ := Riconosci([]byte{5, 0, 0, 0, 0x0a, 'x'}, 3306); s != "" {
		t.Error("handshake troncato riconosciuto")
	}
	lungo := strings.Repeat("A", 10000)
	if _, _, _, b := Riconosci([]byte(lungo), 1); len(b) > maxTesto+4 {
		t.Errorf("banner non troncato: %d", len(b))
	}
}

func TestConfigNonValide(t *testing.T) {
	molte := make([]int, 101)
	for i := range molte {
		molte[i] = i + 1
	}
	casi := []struct {
		cfg  map[string]any
		dati map[string]any
	}{
		{map[string]any{"host": "-x", "ports": []int{1}}, nil},
		{map[string]any{"host": "a b", "ports": []int{1}}, nil},
		{map[string]any{"host": "x", "ports": []int{0}}, nil},
		{map[string]any{"host": "x", "ports": []int{65536}}, nil},
		{map[string]any{"host": "x", "ports": molte}, nil},
		{map[string]any{"host": "x", "http_ports": []int{-1}}, nil},
		{map[string]any{"host": "x", "timeout_ms": 10001}, nil},
		{map[string]any{"host": "x", "wait_ms": 5001}, nil},
		{map[string]any{"host": "x", "concurrency": 33}, nil},
		{map[string]any{"host": "x", "ports": molte[:100], "concurrency": 1}, nil},
		{map[string]any{"host": "x", "sconosciuto": 1}, nil},
		{map[string]any{}, nil},
		{map[string]any{}, map[string]any{"target": map[string]any{"open": []any{22.0}}}},
		{map[string]any{"host": "x"}, map[string]any{"target": []any{22.5}}},
		{map[string]any{"host": "x"}, map[string]any{"target": []any{true}}},
		{map[string]any{"host": "x"}, map[string]any{"target": 42.0}},
		{map[string]any{"host_path": "manca"}, map[string]any{"target": map[string]any{"a": 1}}},
	}
	for i, c := range casi {
		if _, err := esegui(t, c.cfg, c.dati); err == nil {
			t.Errorf("caso %d %v %v: atteso errore", i, c.cfg, c.dati)
		}
	}
}
