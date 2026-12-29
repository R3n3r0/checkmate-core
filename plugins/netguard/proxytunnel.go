package netguard

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// connect apre un tunnel TCP verso r.Host.
func (p *Proxy) connect(w http.ResponseWriter, r *http.Request) {
	host, porta, err := net.SplitHostPort(r.Host)
	if n, errN := strconv.Atoi(porta); err != nil || host == "" || errN != nil || n < 1 || n > 65535 {
		http.Error(w, "proxy netguard: CONNECT vuole host:porta", http.StatusBadRequest)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), p.opz.TimeoutDial)
	dst, err := p.dialConteggiato(ctx, "tcp", r.Host)
	cancel()
	if err != nil {
		if errors.Is(err, ErrBloccato) {
			http.Error(w, "proxy netguard: "+motivoBlocco(err), http.StatusForbidden)
			return
		}
		http.Error(w, "proxy netguard: destinazione non raggiungibile", http.StatusBadGateway)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		_ = dst.Close()
		http.Error(w, "proxy netguard: tunnel non supportato", http.StatusInternalServerError)
		return
	}
	src, buf, err := hj.Hijack()
	if err != nil {
		_ = dst.Close()
		return
	}
	if !p.traccia(src, dst) {
		_ = src.Close()
		_ = dst.Close()
		return
	}
	defer p.dimentica(src, dst)
	if _, err := src.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n")); err != nil {
		return
	}
	p.pompa(src, buf.Reader, dst)
}

// traccia registra i due capi di un tunnel, per chiuderli con il proxy.
// Falso se il proxy e' gia' chiuso.
func (p *Proxy) traccia(cs ...net.Conn) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.chiuso {
		return false
	}
	for _, c := range cs {
		p.tunnel[c] = struct{}{}
	}
	p.wg.Add(1)
	return true
}

func (p *Proxy) dimentica(cs ...net.Conn) {
	p.mu.Lock()
	for _, c := range cs {
		_ = c.Close()
		delete(p.tunnel, c)
	}
	p.mu.Unlock()
	p.wg.Done()
}

// pompa copia i dati nelle due direzioni finche' entrambe non finiscono. I
// byte che il client ha mandato subito dopo il CONNECT, gia' letti dal server
// HTTP, stanno in letti e partono per primi. L'inattivita' conta su tutte e
// due le direzioni insieme: durante un download lungo il client non scrive
// nulla, e il tunnel non va chiuso per questo.
func (p *Proxy) pompa(src net.Conn, letti *bufio.Reader, dst net.Conn) {
	var ultimo atomic.Int64
	ultimo.Store(time.Now().UnixNano())
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		var r io.Reader = src
		if letti != nil && letti.Buffered() > 0 {
			r = io.MultiReader(io.LimitReader(letti, int64(letti.Buffered())), src)
		}
		p.copia(dst, r, src, &ultimo)
	}()
	go func() {
		defer wg.Done()
		p.copia(src, dst, dst, &ultimo)
	}()
	wg.Wait()
}

// copia trasferisce da r (che legge da conn) a dst. Allo scadere della
// lettura continua se l'altra direzione si e' mossa da poco. Alla fine chiude
// in scrittura dst, cosi' l'altra direzione puo' finire di rispondere.
func (p *Proxy) copia(dst io.Writer, r io.Reader, conn net.Conn, ultimo *atomic.Int64) {
	b := make([]byte, 32<<10)
	for {
		_ = conn.SetReadDeadline(time.Now().Add(p.opz.Inattivita))
		n, err := r.Read(b)
		if n > 0 {
			ultimo.Store(time.Now().UnixNano())
			if _, errW := dst.Write(b[:n]); errW != nil {
				break
			}
		}
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() && time.Since(time.Unix(0, ultimo.Load())) < p.opz.Inattivita {
				continue
			}
			break
		}
	}
	if cw, ok := dst.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	} else if c, ok := dst.(io.Closer); ok {
		_ = c.Close()
	}
}

// motivoBlocco e' il messaggio di netguard senza il prefisso dell'operazione
// di rete ("dial tcp ...: "), che ripete l'indirizzo.
func motivoBlocco(err error) string {
	s := err.Error()
	if i := strings.Index(s, ErrBloccato.Error()); i >= 0 {
		s = s[i:]
	}
	return tronca(s, 300)
}

func tronca(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}
