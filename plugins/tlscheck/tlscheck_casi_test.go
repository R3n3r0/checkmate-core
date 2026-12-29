package main

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"
)

// --- casi sui certificati ---

func TestCertificatoValido(t *testing.T) {
	c := nuovaCA(t)
	conRadici(t, c.radici())
	porta := serverTLS(t, foglia(t, &c, opzioniFoglia{nomi: []string{"localhost"}}), tls.VersionTLS12, 0)

	out := esegui(t, cfgLocale(porta, ""), nil)
	res := out.Data["result"].(map[string]any)
	if res["reachable"] != true || res["chain_valid"] != true || res["hostname_valid"] != true {
		t.Fatalf("risultato = %v", res)
	}
	if res["tls_version"] != "TLS 1.3" {
		t.Errorf("tls_version = %v", res["tls_version"])
	}
	if res["cipher_suite"] == "" || res["key_type"] != "ECDSA" || res["key_bits"] != 256 {
		t.Errorf("cipher/chiave = %v %v %v", res["cipher_suite"], res["key_type"], res["key_bits"])
	}
	if res["tls10"].(map[string]any)["accepted"] != false || res["tls11"].(map[string]any)["accepted"] != false {
		t.Errorf("il server non accetta TLS 1.0/1.1: %v %v", res["tls10"], res["tls11"])
	}

	fs := findingPerChiave(t, out)
	// La porta non e' la 443: la chiave porta il numero.
	k := fmt.Sprintf("expiry:%d", porta)
	if len(fs) != 1 || fs[k] == nil {
		t.Fatalf("atteso il solo finding di scadenza in info, ottenuti %v", fs)
	}
	if fs[k]["severity"] != "info" || fs[k]["kind"] != "tls-certificate" || fs[k]["asset"] != "127.0.0.1" {
		t.Errorf("finding scadenza = %v", fs[k])
	}

	var r struct {
		Rows []map[string]any `json:"rows"`
	}
	if err := json.Unmarshal(out.Render, &r); err != nil || len(r.Rows) < 6 {
		t.Fatalf("render = %s (%v)", out.Render, err)
	}
}

func TestCertificatoScaduto(t *testing.T) {
	c := nuovaCA(t)
	conRadici(t, c.radici())
	porta := serverTLS(t, foglia(t, &c, opzioniFoglia{
		nomi: []string{"localhost"}, notBefore: time.Now().Add(-48 * time.Hour), notAfter: time.Now().Add(-24 * time.Hour),
	}), tls.VersionTLS12, 0)

	fs := findingPerChiave(t, esegui(t, cfgLocale(porta, ""), nil))
	if f := fs[fmt.Sprintf("expiry:%d", porta)]; f == nil || f["severity"] != "high" {
		t.Fatalf("scadenza = %v", f)
	}
	// La catena fallisce solo per la scadenza: niente finding doppio.
	if f := fs[fmt.Sprintf("chain:%d", porta)]; f != nil {
		t.Errorf("la scadenza non deve ripetersi come catena non valida: %v", f)
	}
}

func TestCertificatoInScadenza(t *testing.T) {
	c := nuovaCA(t)
	conRadici(t, c.radici())
	porta := serverTLS(t, foglia(t, &c, opzioniFoglia{nomi: []string{"localhost"}, notAfter: time.Now().Add(10 * 24 * time.Hour)}), tls.VersionTLS12, 0)

	fs := findingPerChiave(t, esegui(t, cfgLocale(porta, ""), nil))
	if f := fs[fmt.Sprintf("expiry:%d", porta)]; f == nil || f["severity"] != "medium" {
		t.Fatalf("scadenza entro 30 giorni = %v", f)
	}
	// Con una soglia piu' bassa torna info.
	fs = findingPerChiave(t, esegui(t, cfgLocale(porta, `,"warn_days":5`), nil))
	if f := fs[fmt.Sprintf("expiry:%d", porta)]; f["severity"] != "info" {
		t.Fatalf("con warn_days=5 doveva essere info: %v", f)
	}
}

func TestCatenaNonValida(t *testing.T) {
	// Nessuna radice iniettata e certificato autofirmato: la catena non regge.
	conRadici(t, x509.NewCertPool())
	porta := serverTLS(t, foglia(t, nil, opzioniFoglia{nomi: []string{"localhost"}}), tls.VersionTLS12, 0)

	out := esegui(t, cfgLocale(porta, ""), nil)
	fs := findingPerChiave(t, out)
	f := fs[fmt.Sprintf("chain:%d", porta)]
	if f == nil || f["severity"] != "high" {
		t.Fatalf("catena = %v", f)
	}
	// Non e' fatale: il resto dei controlli c'e'.
	if out.Data["result"].(map[string]any)["tls_version"] == nil {
		t.Error("una catena non valida non deve fermare l'analisi")
	}
}

func TestNomeNonCorrispondente(t *testing.T) {
	c := nuovaCA(t)
	conRadici(t, c.radici())
	porta := serverTLS(t, foglia(t, &c, opzioniFoglia{nomi: []string{"altro.esempio.it"}}), tls.VersionTLS12, 0)

	fs := findingPerChiave(t, esegui(t, cfgLocale(porta, ""), nil))
	f := fs[fmt.Sprintf("hostname:%d", porta)]
	if f == nil || f["severity"] != "high" || !strings.Contains(f["title"].(string), "localhost") {
		t.Fatalf("hostname = %v", f)
	}

	// Raggiunto per IP senza sni: segnalato, ma solo low.
	fs = findingPerChiave(t, esegui(t, fmt.Sprintf(`{"host":"127.0.0.1","port":%d,"timeout_ms":3000}`, porta), nil))
	if f := fs[fmt.Sprintf("hostname:%d", porta)]; f == nil || f["severity"] != "low" {
		t.Fatalf("hostname per IP = %v", f)
	}
}

func TestIPNelCertificato(t *testing.T) {
	c := nuovaCA(t)
	conRadici(t, c.radici())
	porta := serverTLS(t, foglia(t, &c, opzioniFoglia{ip: []net.IP{net.ParseIP("127.0.0.1")}}), tls.VersionTLS12, 0)
	fs := findingPerChiave(t, esegui(t, fmt.Sprintf(`{"host":"127.0.0.1","port":%d}`, porta), nil))
	if f := fs[fmt.Sprintf("hostname:%d", porta)]; f != nil {
		t.Fatalf("il certificato copre l'IP: %v", f)
	}
}
