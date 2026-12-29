package main

import (
	"crypto/sha1" //nolint:gosec // come SSLBL
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"go-va-continous-scanner/plugincontract"
)

func TestCertificatoRevocato(t *testing.T) {
	var crl []byte
	srvCRL := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/pkix-crl")
		w.Write(crl)
	}))
	defer srvCRL.Close()
	p := nuovaPKI(t, srvCRL.URL+"/ca.crl")
	crl = p.crl(t, big.NewInt(7), p.foglia.SerialNumber)
	porta := serverTLS(t, &tls.Config{Certificates: []tls.Certificate{p.certificatoTLS}}, nil)
	ps := strconv.Itoa(porta)
	out := esegui(t, `{"host":"127.0.0.1","ports":[`+ps+`],"versions":["tls1.3"],"jarm":false}`)
	fs := findingsDi(t, out)
	f := fs["tls-revocation "+ps+"/revoked"]
	if f == nil || f["severity"] != "high" {
		t.Fatalf("revoca: %v (ho %v)", f, chiavi(fs))
	}
	if ev := f["evidence"].(map[string]any); ev["method"] != "crl" {
		t.Errorf("metodo: %v", ev["method"])
	}

	// La stessa CA senza il seriale: nessun finding di revoca.
	crl = p.crl(t, big.NewInt(7))
	porta2 := serverTLS(t, &tls.Config{Certificates: []tls.Certificate{p.certificatoTLS}}, nil)
	out = esegui(t, `{"host":"127.0.0.1","ports":[`+strconv.Itoa(porta2)+`],"versions":["tls1.3"],"jarm":false}`)
	for k := range findingsDi(t, out) {
		if strings.HasPrefix(k, "tls-revocation") {
			t.Errorf("revoca inattesa %s", k)
		}
	}
}

func TestCRLIrraggiungibileNessunFinding(t *testing.T) {
	srvCRL := httptest.NewServer(http.NotFoundHandler())
	u := srvCRL.URL
	srvCRL.Close()
	p := nuovaPKI(t, u+"/ca.crl")
	porta := serverTLS(t, &tls.Config{Certificates: []tls.Certificate{p.certificatoTLS}}, nil)
	out := esegui(t, `{"host":"127.0.0.1","ports":[`+strconv.Itoa(porta)+`],"versions":["tls1.3"],"jarm":false}`)
	if _, ok := out.Data[plugincontract.FindingsPort]; ok {
		t.Error("findings emessi con la CRL irraggiungibile")
	}
}

func TestSSLBL(t *testing.T) {
	p := nuovaPKI(t, "")
	h := sha1.Sum(p.foglia.Raw) //nolint:gosec
	var chiave string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		chiave = r.Header.Get("Auth-Key")
		w.Write([]byte("# abuse.ch SSLBL\n# Listingdate,SHA1,Listingreason\n2024-01-01 00:00:00," + hex.EncodeToString(h[:]) + ",Cobalt Strike C&C\n2024-01-01 00:00:00,0000000000000000000000000000000000000000,Altro\n"))
	}))
	defer srv.Close()
	t.Setenv(envSSLBL, srv.URL+"/sslblacklist.csv")
	t.Setenv("TLSDEEP_TEST_SSLBL", "chiave-segreta")
	muSSLBL.Lock()
	sslbl = nil
	muSSLBL.Unlock()

	porta := serverTLS(t, &tls.Config{Certificates: []tls.Certificate{p.certificatoTLS}}, nil)
	ps := strconv.Itoa(porta)
	out := esegui(t, `{"host":"127.0.0.1","ports":[`+ps+`],"versions":["tls1.3"],"jarm":false,"revocation":false,"sslbl":true,"sslbl_key_env":"TLSDEEP_TEST_SSLBL"}`)
	fs := findingsDi(t, out)
	f := fs["threat-intel sslbl/certificate:"+ps]
	if f == nil || f["severity"] != "high" || !strings.Contains(f["detail"].(string), "Cobalt Strike") {
		t.Fatalf("SSLBL: %v", f)
	}
	if chiave != "chiave-segreta" {
		t.Error("Auth-Key non inviata")
	}
	tutto, _ := json.Marshal(out)
	if strings.Contains(string(tutto), "chiave-segreta") {
		t.Error("la chiave e' finita in uscita")
	}
}

func TestLeggiSSLBLRifiuta(t *testing.T) {
	if _, err := leggiSSLBL(strings.NewReader("<html>login</html>")); err == nil {
		t.Error("pagina HTML accettata come SSLBL")
	}
}
