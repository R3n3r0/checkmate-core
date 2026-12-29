package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func fnd(asset, kind, key, sev, titolo string, porta int) map[string]any {
	m := map[string]any{"asset": asset, "kind": kind, "key": key, "severity": sev, "title": titolo}
	if porta > 0 {
		m["port"] = porta
		m["protocol"] = "tcp"
	}
	return m
}

var findingTipo = []any{
	fnd("10.0.0.1", "open-port", "tcp/23", "high", "Telnet aperto", 23),
	fnd("10.0.0.2", "cve", "CVE-2024-6387", "critical", "OpenSSH vulnerabile a CVE-2024-6387", 22),
	fnd("10.0.0.1", "open-port", "tcp/22", "info", "SSH aperto", 22),
	fnd("10.0.0.2", "http-header", "strict-transport-security", "medium", "HSTS mancante", 0),
	fnd("10.0.0.3", "cve", "CVE-2023-1", "critical", "Altra CVE", 443),
}

// ricevitore registra i corpi ricevuti.
func ricevitore(t *testing.T) (*httptest.Server, *[][]byte) {
	t.Helper()
	var corpi [][]byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		corpi = append(corpi, b)
	}))
	t.Cleanup(srv.Close)
	return srv, &corpi
}
