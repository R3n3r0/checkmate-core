package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/netguard"
)

type controllore struct {
	risolutore Risolutore
	schema     string
	http       bool
}

func (c *controllore) controllaTutti(ctx context.Context, nomi []string, paralleli int) []Esito {
	esiti := make([]Esito, len(nomi))
	lavoro := make(chan int)
	var wg sync.WaitGroup
	for w := 0; w < paralleli && w < len(nomi); w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range lavoro {
				esiti[i] = c.controlla(ctx, nomi[i])
			}
		}()
	}
	for i := range nomi {
		if ctx.Err() != nil {
			esiti[i] = Esito{Host: nomi[i], Stato: "error", Nota: "tempo scaduto prima del controllo"}
			continue
		}
		lavoro <- i
	}
	close(lavoro)
	wg.Wait()
	return esiti
}

// controlla esamina un nome: catena CNAME, servizio, NXDOMAIN e, se serve,
// la GET di conferma.
func (c *controllore) controlla(ctx context.Context, host string) Esito {
	e := Esito{Host: host}
	r, err := c.risolutore.Risolvi(ctx, host)
	if err != nil {
		e.Stato, e.Nota = "error", err.Error()
		return e
	}
	e.Catena = r.Catena
	if len(r.Catena) == 0 {
		e.Stato = "no-cname"
		return e
	}
	srv, target := TrovaServizio(r.Catena)
	if srv != nil {
		e.Servizio = srv.Nome
	}
	ev := map[string]any{"cname_chain": r.Catena, "nxdomain": r.NXDomain}
	if r.NXDomain {
		switch {
		case srv != nil && srv.NXDomain:
			ev["service"], ev["confirmed_by"] = srv.Nome, "nxdomain"
			e.Stato = "vulnerable"
			e.Finding = nuovoFinding(host, srv.ID, plugincontract.SeverityHigh,
				"Sottodominio rivendicabile su "+srv.Nome,
				"Il CNAME punta a "+target+", che non esiste piu': chiunque crei su "+srv.Nome+" una risorsa con quel nome prende il controllo del sottodominio (pagine, cookie del dominio, phishing credibile). Togliere subito il record DNS, o ricreare la risorsa presso il servizio.",
				ev, srv.Riferimenti)
		case srv != nil:
			ev["service"] = srv.Nome
			e.Stato = "dangling"
			e.Finding = nuovoFinding(host, srv.ID, plugincontract.SeverityMedium,
				"CNAME orfano verso "+srv.Nome,
				"Il CNAME punta a "+target+", che non esiste piu'. Per "+srv.Nome+" il takeover si conferma di solito dalla pagina del servizio, che senza un indirizzo non si puo' vedere: togliere il record DNS se il servizio non e' piu' in uso.",
				ev, srv.Riferimenti)
		default:
			ultimo := r.Catena[len(r.Catena)-1]
			e.Stato = "dangling"
			e.Finding = nuovoFinding(host, keyOrfano, plugincontract.SeverityMedium,
				"CNAME orfano verso "+tronca(ultimo, 100),
				"La catena CNAME finisce su un nome che non esiste (NXDOMAIN). Il servizio non e' nel catalogo del plugin: se chiunque puo' registrare quel nome, o il dominio che lo contiene, il sottodominio e' rivendicabile. Togliere il record DNS se non serve piu'.",
				ev, []string{"https://github.com/EdOverflow/can-i-take-over-xyz"})
		}
		return e
	}
	if srv == nil {
		e.Stato = "ok"
		return e
	}
	if len(srv.Firme) == 0 || !c.http {
		e.Stato, e.Nota = "ok", "il target esiste"
		return e
	}
	if len(r.Indirizzi) == 0 {
		e.Stato, e.Nota = "ok", "il target esiste ma non ha indirizzi: GET non possibile"
		return e
	}
	status, corpo, err := c.scarica(ctx, host, r.Indirizzi)
	if err != nil {
		e.Stato, e.Nota = "error", "GET di conferma: "+err.Error()
		return e
	}
	firma := srv.CercaFirma(status, corpo)
	if firma == "" {
		e.Stato, e.Nota = "ok", fmt.Sprintf("GET %d senza la pagina di %s", status, srv.Nome)
		return e
	}
	ev["service"], ev["confirmed_by"] = srv.Nome, "http-fingerprint"
	ev["http_status"], ev["fingerprint"], ev["scheme"] = status, firma, c.schema
	e.Stato = "vulnerable"
	e.Finding = nuovoFinding(host, srv.ID, plugincontract.SeverityHigh,
		"Sottodominio rivendicabile su "+srv.Nome,
		"Il CNAME punta a "+target+" e "+srv.Nome+" risponde con la pagina di una risorsa non assegnata: chiunque la crei con quel nome prende il controllo del sottodominio. Togliere subito il record DNS, o ricreare la risorsa presso il servizio.",
		ev, srv.Riferimenti)
	return e
}

// scarica fa la GET di conferma a schema://host/. La connessione va a uno
// degli indirizzi risolti con lo stesso resolver dei CNAME, attraverso
// netguard; Host e SNI restano quelli del sottodominio. I redirect non si
// seguono e il certificato non si verifica: un servizio che non ha la risorsa
// non ha nemmeno il certificato del nome, e la richiesta non porta dati.
func (c *controllore) scarica(ctx context.Context, host string, indirizzi []string) (int, string, error) {
	ip, err := netip.ParseAddr(indirizzi[0])
	if err != nil {
		return 0, "", fmt.Errorf("indirizzo non valido")
	}
	if err := netguard.Verifica(ip); err != nil {
		return 0, "", err
	}
	dest := net.JoinHostPort(ip.String(), portaHTTP[c.schema])
	d := netguard.Dialer(timeoutHTTP)
	tr := netguard.Transport()
	tr.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return d.DialContext(ctx, network, dest)
	}
	tr.TLSClientConfig = &tls.Config{ServerName: host, InsecureSkipVerify: true} //nolint:gosec // vedi sopra
	tr.MaxResponseHeaderBytes = maxHeader
	tr.DisableKeepAlives = true
	client := &http.Client{
		Transport:     tr,
		Timeout:       timeoutHTTP,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	u := (&url.URL{Scheme: c.schema, Host: host, Path: "/"}).String()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return 0, "", fmt.Errorf("richiesta non valida")
	}
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Accept", "*/*")
	// L'IP e' quello del sottodominio, risolto e controllato qui sopra: con
	// gli ambiti dell'esecuzione conta il nome.
	resp, err := client.Do(req.WithContext(netguard.PerNome(ctx, host, ip)))
	if err != nil {
		return 0, "", errors.New(pulisci(err))
	}
	defer resp.Body.Close()
	corpo, err := io.ReadAll(io.LimitReader(resp.Body, maxCorpo))
	if err != nil {
		return 0, "", fmt.Errorf("lettura della risposta fallita: %s", pulisci(err))
	}
	return resp.StatusCode, string(corpo), nil
}

func nuovoFinding(host, key string, sev plugincontract.Severity, titolo, dettaglio string, ev map[string]any, rif []string) *plugincontract.Finding {
	f := plugincontract.Finding{
		Asset: host, Kind: kindTakeover, Key: key, Severity: sev,
		Title: titolo, Detail: dettaglio, Evidence: ev, References: rif,
	}
	if !f.Normalize() {
		return nil
	}
	return &f
}

// pulisci toglie la URL dagli errori e accorcia i blocchi di netguard.
func pulisci(err error) string {
	err = netguard.SenzaURL(err)
	s := err.Error()
	if errors.Is(err, netguard.ErrBloccato) {
		if i := strings.Index(s, netguard.ErrBloccato.Error()); i >= 0 {
			return s[i:]
		}
	}
	if errors.Is(err, context.DeadlineExceeded) || strings.Contains(s, "deadline exceeded") || strings.Contains(s, "Client.Timeout") {
		return "tempo scaduto"
	}
	return tronca(s, 300)
}
