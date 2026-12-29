package netguard

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"slices"
	"strings"
)

func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !p.autorizzato(r) {
		w.Header().Set("Proxy-Authenticate", `Basic realm="netguard"`)
		http.Error(w, "credenziale del proxy netguard assente o errata", http.StatusProxyAuthRequired)
		return
	}
	select {
	case p.slot <- struct{}{}:
		defer func() { <-p.slot }()
	default:
		http.Error(w, fmt.Sprintf("proxy netguard: oltre %d connessioni contemporanee", p.opz.MaxConnessioni), http.StatusServiceUnavailable)
		return
	}
	if r.Method == http.MethodConnect {
		p.connect(w, r)
		return
	}
	// Una richiesta a un proxy ha la URL assoluta; una relativa e' qualcuno
	// che parla al proxy come a un server. HTTPS passa solo da CONNECT: il
	// proxy non apre TLS per conto del client.
	if !r.URL.IsAbs() || r.URL.Scheme != "http" || r.URL.Host == "" {
		http.Error(w, "proxy netguard: attesa una URL http assoluta o CONNECT", http.StatusBadRequest)
		return
	}
	r.Header.Del("Proxy-Authorization")
	p.rp.ServeHTTP(w, r)
}

// autorizzato confronta la credenziale Basic in tempo costante.
func (p *Proxy) autorizzato(r *http.Request) bool {
	tipo, valore, ok := strings.Cut(r.Header.Get("Proxy-Authorization"), " ")
	if !ok || !strings.EqualFold(tipo, "basic") {
		return false
	}
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(valore))
	if err != nil {
		return false
	}
	_, pass, ok := strings.Cut(string(b), ":")
	return ok && subtle.ConstantTimeCompare([]byte(pass), []byte(p.token)) == 1
}

// dialConteggiato apre la connessione con il Dialer controllato e tiene il
// conto di aperte e rifiutate.
func (p *Proxy) dialConteggiato(ctx context.Context, network, addr string) (net.Conn, error) {
	c, err := p.dial(ctx, network, addr)
	if err != nil {
		if errors.Is(err, ErrBloccato) {
			p.registraRifiuto(addr)
		}
		return nil, err
	}
	p.connessioni.Add(1)
	return c, nil
}

func (p *Proxy) registraRifiuto(addr string) {
	p.rifiutate.Add(1)
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.destinazioni) < maxRifiutateRicordate {
		p.destinazioni = append(p.destinazioni, tronca(addr, 270))
	}
}

// registraFuori conta una connessione fuori dall'ambito lasciata passare in
// "registra". Le rifiutate le conta gia' dialConteggiato.
func (p *Proxy) registraFuori(host string, passata bool) {
	if !passata {
		return
	}
	p.fuoriAmbito.Add(1)
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.fuoriVisti) < maxRifiutateRicordate && !slices.Contains(p.fuoriVisti, host) {
		p.fuoriVisti = append(p.fuoriVisti, tronca(host, 270))
	}
}

// erroreForward risponde a una richiesta in chiaro che non e' arrivata a
// destinazione. Il corpo non cita la URL: path e query possono contenere un
// token.
func (p *Proxy) erroreForward(w http.ResponseWriter, _ *http.Request, err error) {
	if errors.Is(err, ErrBloccato) {
		http.Error(w, "proxy netguard: "+motivoBlocco(err), http.StatusForbidden)
		return
	}
	http.Error(w, "proxy netguard: destinazione non raggiungibile", http.StatusBadGateway)
}
