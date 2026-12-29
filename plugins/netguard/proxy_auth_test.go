package netguard

import (
	"bufio"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
)

func TestProxyCredenziale(t *testing.T) {
	p := avvia(t, OpzioniProxy{})
	for nome, header := range map[string]string{
		"assente":   "",
		"errata":    "Basic " + base64.StdEncoding.EncodeToString([]byte("checkmate:no")),
		"non basic": "Bearer " + p.token,
	} {
		conn, err := net.Dial("tcp", p.Indirizzo())
		if err != nil {
			t.Fatal(err)
		}
		req := "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n"
		if header != "" {
			req += "Proxy-Authorization: " + header + "\r\n"
		}
		io.WriteString(conn, req+"\r\n")
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		conn.Close()
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != http.StatusProxyAuthRequired {
			t.Errorf("%s: stato %d, atteso 407", nome, resp.StatusCode)
		}
	}
	if st := p.Statistiche(); st.Connessioni != 0 {
		t.Fatalf("connessioni aperte senza credenziale: %+v", st)
	}
}

func TestProxyRichiesteNonDaProxy(t *testing.T) {
	p := avvia(t, OpzioniProxy{})
	auth := "Basic " + base64.StdEncoding.EncodeToString([]byte("checkmate:"+p.token))
	for _, riga := range []string{"GET /relativa HTTP/1.1", "CONNECT senzaporta HTTP/1.1", "CONNECT host:99999 HTTP/1.1"} {
		conn, err := net.Dial("tcp", p.Indirizzo())
		if err != nil {
			t.Fatal(err)
		}
		io.WriteString(conn, riga+"\r\nHost: x\r\nProxy-Authorization: "+auth+"\r\n\r\n")
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		conn.Close()
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%q: stato %d, atteso 400", riga, resp.StatusCode)
		}
	}
}

func TestURLEValidaURLProxy(t *testing.T) {
	p := avvia(t, OpzioniProxy{})
	if err := ValidaURLProxy(p.URL()); err != nil {
		t.Fatalf("URL del proxy rifiutata: %v", err)
	}
	if strings.Contains(p.Indirizzo(), p.token) {
		t.Fatal("Indirizzo contiene la credenziale")
	}
	for _, u := range []string{"", "http://127.0.0.1:3128", "https://u:p@127.0.0.1:3128", "http://u:p@10.0.0.1:3128", "http://u:p@127.0.0.1:3128/x", "socks5://u:p@127.0.0.1:1080"} {
		if ValidaURLProxy(u) == nil {
			t.Errorf("%q accettata", u)
		}
	}
	if _, err := AvviaProxy(OpzioniProxy{MaxConnessioni: 5000}); err == nil {
		t.Fatal("MaxConnessioni fuori scala accettato")
	}
}

func TestProxyEnv(t *testing.T) {
	if ProxyEnv("") != nil {
		t.Fatal("ambiente senza proxy non vuoto")
	}
	env := strings.Join(ProxyEnv("http://u:p@127.0.0.1:1"), "\n")
	for _, k := range []string{"HTTP_PROXY=http://u:p@127.0.0.1:1", "https_proxy=http://u:p@127.0.0.1:1", "NO_PROXY=", "no_proxy="} {
		if !strings.Contains(env, k) {
			t.Errorf("manca %s", k)
		}
	}
}
