package netguard

import (
	"context"
	"crypto/tls"
	"net"
	"net/netip"
	"sync/atomic"
	"syscall"
	"time"
)

// corrente e' l'ambito del processo (UsaAmbito).
var corrente atomic.Pointer[Ambito]

// UsaAmbito imposta l'ambito del processo, che vale per il Dialer, il
// Transport e il Client di questo package, e ritorna la funzione che
// rimette quello di prima. La chiama l'SDK intorno a ogni Execute: un
// processo isolato serve una richiesta alla volta. Non va usata nel
// processo dell'host, dove girano piu' esecuzioni insieme (il proxy ha il
// suo ambito, OpzioniProxy.Ambito). nil toglie l'ambito.
func UsaAmbito(a *Ambito) (ripristina func()) {
	prima := corrente.Swap(a)
	return func() { corrente.Store(prima) }
}

// AmbitoCorrente e' l'ambito del processo, nil se non ce n'e' uno.
func AmbitoCorrente() *Ambito { return corrente.Load() }

// ambitoVerificato e' la chiave di contesto con cui DialContext dice al
// controllo sull'indirizzo risolto che l'host e' gia' stato confrontato con
// l'ambito; il valore e' un verificato.
type ambitoVerificato struct{}

// verificato e' l'esito del confronto di DialContext: l'ambito, il nome
// ammesso (se l'host era un nome, o un IP con PerNome) e se la connessione
// e' gia' stata segnalata come fuori in "registra".
type verificato struct {
	a         *Ambito
	nome      string
	segnalata bool
}

// DialerControllato e' il net.Dialer di netguard: il controllo
// sull'indirizzo risolto (Verifica) e, con un ambito, il confronto
// dell'host prima della risoluzione e dell'indirizzo risolto dopo (un nome
// ammesso che va su un IP non pubblico vuole anche una voce IP o rete). Va usato con DialContext o Dial: chi
// passa il net.Dialer interno a una libreria (tls.Dialer, un client LDAP)
// salta il confronto del nome, e il controllo sull'indirizzo risolto allora
// confronta l'IP con l'ambito, che di solito ha nomi: la connessione si
// rifiuta (meglio un errore che una connessione non controllata).
type DialerControllato struct {
	net.Dialer

	// fonte da' l'ambito della connessione; nil vuol dire l'ambito del
	// processo (AmbitoCorrente).
	fonte func() *Ambito
	// segnala, se non nil, riceve le connessioni fuori dall'ambito al posto
	// del log su stderr: passata e' vero in "registra".
	segnala func(host string, passata bool)

	// Extra, se non nil, e' un controllo aggiuntivo sull'indirizzo risolto,
	// eseguito dentro il ControlContext del dialer (quindi onorato, a
	// differenza di net.Dialer.Control, che Go ignora quando ControlContext
	// e' impostato). Lo usa chi vuole restringere oltre l'ambito, per esempio
	// l'endpoint LLM in http ammesso solo verso reti private.
	Extra func(network, address string, c syscall.RawConn) error
}

// Dialer ritorna un DialerControllato con l'ambito del processo.
func Dialer(timeout time.Duration) *DialerControllato {
	return nuovoDialer(timeout, nil, nil)
}

func nuovoDialer(timeout time.Duration, fonte func() *Ambito, segnala func(string, bool)) *DialerControllato {
	d := &DialerControllato{fonte: fonte, segnala: segnala}
	d.Dialer = net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second, ControlContext: d.controlla}
	return d
}

// ambito e' l'ambito con cui controllare una connessione.
func (d *DialerControllato) ambito() *Ambito {
	if d.fonte != nil {
		return d.fonte()
	}
	return AmbitoCorrente()
}

// fuori registra una connessione fuori dall'ambito.
func (d *DialerControllato) fuori(a *Ambito, host string, passata bool) {
	if d.segnala != nil {
		d.segnala(host, passata)
		return
	}
	a.segnalaNelLog(host, passata)
}

// DialContext confronta l'host di address con l'ambito, prima di
// risolverlo, e apre la connessione con il controllo sull'indirizzo
// risolto.
func (d *DialerControllato) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if a := d.ambito(); a != nil {
		host := hostDellIndirizzo(address)
		v := verificato{a: a}
		if ammesso(ctx, a, address, host) {
			if ip, err := netip.ParseAddr(host); err != nil {
				v.nome = host
			} else {
				v.nome = nomeDiPerNome(ctx, a, ip)
			}
		} else {
			if !a.registra {
				d.fuori(a, host, false)
				return nil, &net.OpError{Op: "dial", Net: network, Err: erroreFuori(host)}
			}
			d.fuori(a, host, true)
			v.segnalata = true
		}
		ctx = context.WithValue(ctx, ambitoVerificato{}, v)
	}
	return d.Dialer.DialContext(ctx, network, address)
}

// Dial e' DialContext senza contesto.
func (d *DialerControllato) Dial(network, address string) (net.Conn, error) {
	return d.DialContext(context.Background(), network, address)
}

// Net e' il net.Dialer interno, per le librerie che lo vogliono (il client
// DNS, che si collega a un resolver per indirizzo). Le regole
// sull'indirizzo risolto valgono; con un ambito si confronta l'IP risolto,
// non il nome: un nome autorizzato si rifiuta se il suo IP non e'
// nell'ambito. Per un nome si usano DialContext o DialTLSContext.
func (d *DialerControllato) Net() *net.Dialer { return &d.Dialer }

// DialTLSContext apre una connessione con DialContext e vi fa l'handshake
// TLS, come tls.Dialer: senza ServerName nella config usa l'host di
// address. Chiude la connessione se l'handshake fallisce.
func (d *DialerControllato) DialTLSContext(ctx context.Context, network, address string, cfg *tls.Config) (*tls.Conn, error) {
	if d.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, d.Timeout)
		defer cancel()
	}
	if !d.Deadline.IsZero() {
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, d.Deadline)
		defer cancel()
	}
	raw, err := d.DialContext(ctx, network, address)
	if err != nil {
		return nil, err
	}
	if cfg == nil {
		cfg = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	if cfg.ServerName == "" {
		cfg = cfg.Clone()
		if h, _, err := net.SplitHostPort(address); err == nil {
			cfg.ServerName = h
		} else {
			cfg.ServerName = address
		}
	}
	c := tls.Client(raw, cfg)
	if err := c.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		return nil, err
	}
	return c, nil
}
