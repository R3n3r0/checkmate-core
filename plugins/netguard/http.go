package netguard

import (
	"errors"
	"fmt"
	"net/http"
	neturl "net/url"
	"strings"
	"time"
)

// Transport ritorna un clone di http.DefaultTransport che dialoga solo
// attraverso il Dialer controllato. Chi lo riceve puo' ritoccarne la
// configurazione TLS.
//
// Il proxy di ambiente (HTTP_PROXY, HTTPS_PROXY) e' spento: con un proxy il
// Dialer vedrebbe solo l'indirizzo del proxy, e la destinazione vera, magari
// 169.254.169.254, la raggiungerebbe il proxy senza alcun controllo.
func Transport() *http.Transport {
	t := http.DefaultTransport.(*http.Transport).Clone()
	d := Dialer(30 * time.Second)
	t.DialContext = d.DialContext
	t.Proxy = nil
	return t
}

// Client ritorna un http.Client controllato, con al massimo MaxRedirect
// redirect e il timeout indicato (0 = nessun timeout del client: resta quello
// del contesto della richiesta).
func Client(timeout time.Duration) *http.Client {
	return &http.Client{
		Transport:     Transport(),
		Timeout:       timeout,
		CheckRedirect: LimitaRedirect,
	}
}

// LimitaRedirect e' la CheckRedirect di Client. Con un ambito in
// "applica" (AmbitoCorrente) rifiuta un redirect verso un host fuori, prima
// ancora della connessione, che il Dialer rifiuterebbe comunque. L'errore
// non cita la URL: puo' contenere un token.
func LimitaRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= MaxRedirect {
		return fmt.Errorf("troppi redirect (massimo %d)", MaxRedirect)
	}
	if a := AmbitoCorrente(); a != nil && req != nil && req.URL != nil && !a.registra && !a.Ammette(req.URL.Hostname()) {
		host := hostDellIndirizzo(req.URL.Hostname())
		a.segnalaNelLog(host, false)
		return fmt.Errorf("%w (redirect verso %s rifiutato: fuori dagli ambiti autorizzati)", ErrBloccato, tronca(host, 260))
	}
	return nil
}

// SenzaURL toglie la URL dagli errori di net/http, che la riportano per
// intero: path e query di un webhook contengono spesso il token.
func SenzaURL(err error) error {
	var ue *neturl.Error
	if errors.As(err, &ue) {
		return fmt.Errorf("%s: %w", ue.Op, ue.Err)
	}
	return err
}

// Oscura riduce una URL a schema e host — senza credenziali, path e query —
// per poterla citare in un messaggio senza esporre segreti.
func Oscura(u string) string {
	p, err := neturl.Parse(strings.TrimSpace(u))
	if err != nil || p.Host == "" {
		return "(URL non mostrata)"
	}
	return p.Scheme + "://" + p.Host
}
