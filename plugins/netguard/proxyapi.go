package netguard

import (
	"errors"
	"net"
	"net/http"
	neturl "net/url"
	"strconv"
)

// URL e' la URL del proxy, con la credenziale: http://checkmate:<token>@127.0.0.1:<porta>.
// Contiene un segreto di breve durata: non va scritta in log, risultati o
// errori.
func (p *Proxy) URL() string {
	u := neturl.URL{Scheme: "http", User: neturl.UserPassword(proxyUtente, p.token), Host: p.ln.Addr().String()}
	return u.String()
}

// Indirizzo e' host:porta del proxy, senza credenziale.
func (p *Proxy) Indirizzo() string { return p.ln.Addr().String() }

// Statistiche ritorna cosa e' passato dal proxy fin qui.
func (p *Proxy) Statistiche() StatisticheProxy {
	p.mu.Lock()
	defer p.mu.Unlock()
	return StatisticheProxy{
		Connessioni:             p.connessioni.Load(),
		Rifiutate:               p.rifiutate.Load(),
		Destinazioni:            append([]string(nil), p.destinazioni...),
		FuoriAmbito:             p.fuoriAmbito.Load(),
		DestinazioniFuoriAmbito: append([]string(nil), p.fuoriVisti...),
	}
}

// Close chiude il proxy e ogni tunnel ancora aperto. Idempotente.
func (p *Proxy) Close() error {
	p.mu.Lock()
	if p.chiuso {
		p.mu.Unlock()
		return nil
	}
	p.chiuso = true
	for c := range p.tunnel {
		_ = c.Close()
	}
	p.mu.Unlock()
	err := p.srv.Close()
	p.wg.Wait()
	if t, ok := p.rp.Transport.(*http.Transport); ok {
		t.CloseIdleConnections()
	}
	return err
}

// ProxyEnv ritorna le variabili d'ambiente che indirizzano uno strumento al
// proxy: HTTP_PROXY e HTTPS_PROXY in entrambe le grafie, e NO_PROXY e
// ALL_PROXY vuote, cosi' che un valore ereditato non apra eccezioni. Vanno in
// coda all'ambiente: con chiavi doppie exec usa l'ultima. Vuota se proxyURL e'
// vuota.
func ProxyEnv(proxyURL string) []string {
	if proxyURL == "" {
		return nil
	}
	return []string{
		"HTTP_PROXY=" + proxyURL, "HTTPS_PROXY=" + proxyURL,
		"http_proxy=" + proxyURL, "https_proxy=" + proxyURL,
		"NO_PROXY=", "no_proxy=", "ALL_PROXY=", "all_proxy=",
	}
}

// ValidaURLProxy controlla che u sia la URL di un proxy netguard: http, su
// loopback, con la credenziale. Un plugin la usa prima di consegnarla a uno
// strumento: una URL diversa porterebbe il traffico a un proxy qualunque.
func ValidaURLProxy(u string) error {
	p, err := neturl.Parse(u)
	if err != nil || p.Scheme != "http" || p.User == nil || p.Path != "" || p.RawQuery != "" {
		return errors.New("URL del proxy netguard non valida")
	}
	h, porta, err := net.SplitHostPort(p.Host)
	if err != nil || (h != "127.0.0.1" && h != "::1") {
		return errors.New("il proxy netguard deve essere su loopback")
	}
	if n, err := strconv.Atoi(porta); err != nil || n < 1 || n > 65535 {
		return errors.New("porta del proxy netguard non valida")
	}
	return nil
}
