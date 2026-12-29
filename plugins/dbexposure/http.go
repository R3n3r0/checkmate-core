package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"sync/atomic"

	"go-va-continous-scanner/plugins/netguard"
)

// sondaHTTP e' un client per una sola sonda: sa se la connessione TCP e'
// stata stabilita, per distinguere una porta chiusa da una porta che parla
// un altro protocollo.
type sondaHTTP struct {
	client   *http.Client
	base     string
	connesso atomic.Bool
}

// nuovoHTTP prepara il client. tlsSenzaVerifica e' usato solo dalla sonda
// del kubelet, che espone sempre un certificato autofirmato: della
// controparte interessa sapere se risponde senza credenziali, non chi e'.
func nuovoHTTP(host string, porta int, tlsSenzaVerifica bool) *sondaHTTP {
	s := &sondaHTTP{}
	tr := netguard.Transport()
	dial := tr.DialContext
	tr.DialContext = func(ctx context.Context, rete, indirizzo string) (net.Conn, error) {
		c, err := dial(ctx, rete, indirizzo)
		if err == nil {
			s.connesso.Store(true)
		}
		return c, err
	}
	tr.MaxResponseHeaderBytes = 64 << 10
	schema := "http"
	if tlsSenzaVerifica {
		schema = "https"
		tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} //nolint:gosec // solo kubelet, vedi sopra
	}
	s.client = &http.Client{
		Transport:     tr,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	s.base = (&url.URL{Scheme: schema, Host: net.JoinHostPort(host, strconv.Itoa(porta))}).String()
	return s
}

// richiedi fa una richiesta e legge al massimo maxHTTP byte del corpo.
// troncato dice se il corpo era piu' lungo.
func (s *sondaHTTP) richiedi(ctx context.Context, metodo, percorso string, corpo []byte) (int, http.Header, []byte, bool, error) {
	var body io.Reader
	if corpo != nil {
		body = bytes.NewReader(corpo)
	}
	req, err := http.NewRequestWithContext(ctx, metodo, s.base+percorso, body)
	if err != nil {
		return 0, nil, nil, false, netguard.SenzaURL(err)
	}
	req.Header.Set("User-Agent", "checkmate-db-exposure/0.1")
	req.Header.Set("Accept", "application/json")
	if corpo != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return 0, nil, nil, false, netguard.SenzaURL(err)
	}
	defer resp.Body.Close()
	letto, err := io.ReadAll(io.LimitReader(resp.Body, maxHTTP+1))
	if err != nil {
		return 0, nil, nil, false, netguard.SenzaURL(err)
	}
	troncato := len(letto) > maxHTTP
	if troncato {
		letto = letto[:maxHTTP]
	}
	return resp.StatusCode, resp.Header, letto, troncato, nil
}

func (s *sondaHTTP) esitoErrore(ctx context.Context, err error) Esito {
	if !s.connesso.Load() {
		return esitoConnessione(err)
	}
	return esitoDialogo(ctx, err)
}

var esitoNonRiconosciuto = Esito{Stato: statoAltro, Nota: "porta aperta, risposta HTTP non riconosciuta"}

func esitoNegato(richiesta string, status int) Esito {
	return Esito{Stato: statoAuth, Nota: fmt.Sprintf("%s risponde %d", richiesta, status)}
}
