package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestPorteDaConfigurazione(t *testing.T) {
	ssh := &servizioFinto{segmenti: [][]byte{[]byte("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\r\n")}}
	smtp := &servizioFinto{segmenti: [][]byte{[]byte("220-mail.test ESMTP Exim 4.96\r\n"), []byte("220 benvenuto\r\n")}}
	my := &servizioFinto{segmenti: [][]byte{handshakeMySQL}}
	web := &servizioFinto{http: "HTTP/1.1 200 OK\r\nServer: nginx/1.24.0\r\nContent-Length: 0\r\n\r\n"}
	muto := &servizioFinto{}
	pSSH, pSMTP, pMy, pWeb, pMuto, pChiusa := avvia(t, ssh), avvia(t, smtp), avvia(t, my), avvia(t, web), avvia(t, muto), portaChiusa(t)

	out, err := esegui(t, map[string]any{
		"host": "127.0.0.1", "ports": []int{pSSH, pSMTP, pMy, pWeb, pMuto, pChiusa},
		"http_ports": []int{pWeb}, "wait_ms": 400, "timeout_ms": 1000,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	s := perPorta(out)
	attesi := map[int][3]string{
		pSSH:  {"ssh", "OpenSSH", "9.6p1"},
		pSMTP: {"smtp", "Exim smtpd", "4.96"},
		pMy:   {"mysql", "MySQL", "8.0.36"},
		pWeb:  {"http", "nginx", "1.24.0"},
	}
	if len(s) != len(attesi) {
		t.Fatalf("services: %v", out.Data["services"])
	}
	for p, a := range attesi {
		r := s[p]
		if r["service"] != a[0] || r["product"] != a[1] || r["version"] != a[2] || r["host"] != "127.0.0.1" || r["protocol"] != "tcp" {
			t.Errorf("porta %d: %v, atteso %v", p, r, a)
		}
	}
	if !strings.Contains(s[pSMTP]["banner"].(string), "benvenuto") {
		t.Errorf("banner su due segmenti non letto per intero: %v", s[pSMTP]["banner"])
	}
	if !strings.HasPrefix(web.letto(), "HEAD / HTTP/1.0\r\n") {
		t.Errorf("richiesta HTTP: %q", web.letto())
	}
	if muto.letto() != "" || ssh.letto() != "" {
		t.Errorf("sonda mandata a una porta non HTTP: %q %q", muto.letto(), ssh.letto())
	}
	fs, ok := findings(t, out)
	if !ok || len(fs) != 4 {
		t.Fatalf("findings: %v", fs)
	}
	f := fs["tcp/"+itoa(pSSH)]
	if f == nil || !strings.Contains(f["title"].(string), "OpenSSH 9.6p1") || f["evidence"].(map[string]any)["version"] != "9.6p1" {
		t.Errorf("finding ssh: %v", f)
	}
	stati := map[float64]string{}
	for _, r := range out.Data["result"].(map[string]any)["ports"].([]any) {
		m := r.(map[string]any)
		stati[m["port"].(float64)] = m["state"].(string)
	}
	if stati[float64(pChiusa)] != "closed" || stati[float64(pMuto)] != "open" {
		t.Errorf("stati: %v", stati)
	}
	var rr map[string][]map[string]any
	if err := json.Unmarshal(out.Render, &rr); err != nil || len(rr["rows"]) != 6 {
		t.Errorf("render: %s", out.Render)
	}
}

// Il result di port-scan: host e open.
func TestDaPortScan(t *testing.T) {
	ftp := &servizioFinto{segmenti: [][]byte{[]byte("220 (vsFTPd 3.0.3)\r\n")}}
	p := avvia(t, ftp)
	out, err := esegui(t, map[string]any{"wait_ms": 300}, map[string]any{
		"target": map[string]any{"host": "127.0.0.1", "open": []any{float64(p)}, "open_csv": "x", "closed": []any{}},
	})
	if err != nil {
		t.Fatal(err)
	}
	r := perPorta(out)[p]
	if r["service"] != "ftp" || r["product"] != "vsftpd" || r["version"] != "3.0.3" {
		t.Errorf("ftp: %v", r)
	}
}

// Il result di nmap-scan: services con nome del servizio, che abilita la sonda
// HTTP anche su una porta fuori elenco; le righe udp si saltano.
func TestDaNmap(t *testing.T) {
	web := &servizioFinto{http: "HTTP/1.0 403 Forbidden\r\nServer: Apache/2.4.58 (Ubuntu)\r\n\r\n"}
	p := avvia(t, web)
	out, err := esegui(t, map[string]any{"wait_ms": 300}, map[string]any{
		"target": map[string]any{"host": "127.0.0.1", "services": []any{
			map[string]any{"port": float64(p), "protocol": "tcp", "state": "open", "service": "http"},
			map[string]any{"port": float64(161), "protocol": "udp", "state": "open", "service": "snmp"},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	s := perPorta(out)
	if len(s) != 1 || s[p]["product"] != "Apache httpd" || s[p]["version"] != "2.4.58" {
		t.Errorf("services: %v", s)
	}
	if out.Data["result"].(map[string]any)["scanned"] != float64(1) {
		t.Error("la riga udp non va interrogata")
	}
}

func TestListaDiPorteEHostDalDato(t *testing.T) {
	pop := &servizioFinto{segmenti: [][]byte{[]byte("+OK Dovecot (Ubuntu) ready.\r\n")}}
	p := avvia(t, pop)
	out, err := esegui(t, map[string]any{"host": "127.0.0.1", "wait_ms": 300}, map[string]any{"target": []any{float64(p), float64(p)}})
	if err != nil {
		t.Fatal(err)
	}
	if r := perPorta(out)[p]; r["service"] != "pop3" || r["product"] != "Dovecot pop3d" {
		t.Errorf("pop3: %v", r)
	}
	out, err = esegui(t, map[string]any{"host_path": "asset.ip", "ports": []int{p}, "wait_ms": 300}, map[string]any{
		"target": map[string]any{"asset": map[string]any{"ip": "127.0.0.1"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(perPorta(out)) != 1 {
		t.Error("host_path non usato")
	}
}

// Tutte le porte rifiutate: l'host risponde, il controllo e' fatto (lista
// vuota). Tutte filtrate o nessuna porta: nessuna uscita findings.
func TestStatoDelControllo(t *testing.T) {
	out, err := esegui(t, map[string]any{"host": "127.0.0.1", "ports": []int{portaChiusa(t)}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if fs, ok := findings(t, out); !ok || len(fs) != 0 {
		t.Errorf("porte tutte chiuse: attesa lista vuota, avuto %v %v", fs, ok)
	}
	out, err = esegui(t, map[string]any{"host": "127.0.0.1"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := findings(t, out); ok {
		t.Error("nessuna porta: findings non attesi")
	}
}

func TestMetadataBloccati(t *testing.T) {
	_, err := esegui(t, map[string]any{"host": "169.254.169.254", "ports": []int{80}}, nil)
	if err == nil || !strings.Contains(err.Error(), "bloccata") {
		t.Fatalf("atteso il blocco netguard: %v", err)
	}
}
