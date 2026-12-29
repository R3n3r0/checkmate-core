package main

// Un client minimo del Chrome DevTools Protocol sul canale --remote-debugging-pipe:
// Chromium legge i comandi dal descrittore 3 e scrive risposte ed eventi sul
// 4, un messaggio JSON per volta terminato da un byte nullo. Niente
// websocket e niente porta TCP in ascolto: un'altra pagina, o un altro
// processo sulla macchina, non puo' pilotare il browser.
//
// Il client usa la modalita' "flatten": i comandi per una pagina portano il
// sessionId della sessione aperta con Target.attachToTarget, e gli eventi
// della pagina arrivano con lo stesso sessionId.

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"
)

// maxMessaggio e' il tetto a un messaggio del browser: lo screenshot arriva
// in base64 dentro la risposta di Page.captureScreenshot. Variabile per i
// test.
var maxMessaggio = 48 << 20

// maxEventiInCoda: oltre, il browser sta producendo eventi piu' in fretta di
// quanto li si consumi (una pagina con migliaia di richieste) e la sessione
// si chiude.
const maxEventiInCoda = 20000

var errCDPChiuso = errors.New("canale DevTools chiuso")

type erroreCDP struct {
	Codice    int    `json:"code"`
	Messaggio string `json:"message"`
}

// messaggio e' un comando, una risposta o un evento.
type messaggio struct {
	ID        int             `json:"id,omitempty"`
	Metodo    string          `json:"method,omitempty"`
	Parametri json.RawMessage `json:"params,omitempty"`
	Risultato json.RawMessage `json:"result,omitempty"`
	Errore    *erroreCDP      `json:"error,omitempty"`
	Sessione  string          `json:"sessionId,omitempty"`
}

type cdp struct {
	wmu sync.Mutex
	w   io.Writer

	mu       sync.Mutex
	prossimo int
	attese   map[int]chan messaggio
	coda     []messaggio
	segnale  chan struct{}
	chiuso   chan struct{}
	errore   error
}

// nuovoCDP avvia la lettura da r; i comandi vanno su w.
func nuovoCDP(r io.Reader, w io.Writer) *cdp {
	c := &cdp{w: w, attese: map[int]chan messaggio{}, segnale: make(chan struct{}, 1), chiuso: make(chan struct{})}
	go c.leggi(r)
	return c
}

func (c *cdp) leggi(r io.Reader) {
	br := bufio.NewReaderSize(r, 64<<10)
	var err error
	for {
		var b []byte
		b, err = leggiMessaggio(br)
		if err != nil {
			break
		}
		var m messaggio
		if json.Unmarshal(b, &m) != nil {
			continue
		}
		if m.ID != 0 {
			c.mu.Lock()
			ch := c.attese[m.ID]
			delete(c.attese, m.ID)
			c.mu.Unlock()
			if ch != nil {
				ch <- m
			}
			continue
		}
		if m.Metodo == "" {
			continue
		}
		c.mu.Lock()
		if len(c.coda) >= maxEventiInCoda {
			c.mu.Unlock()
			err = errors.New("troppi eventi dal browser")
			break
		}
		c.coda = append(c.coda, m)
		c.mu.Unlock()
		select {
		case c.segnale <- struct{}{}:
		default:
		}
	}
	c.mu.Lock()
	c.errore = err
	c.mu.Unlock()
	close(c.chiuso)
}

// leggiMessaggio legge fino al prossimo byte nullo, al massimo maxMessaggio.
func leggiMessaggio(br *bufio.Reader) ([]byte, error) {
	var buf []byte
	for {
		parte, err := br.ReadSlice(0)
		if len(buf)+len(parte) > maxMessaggio {
			return nil, fmt.Errorf("messaggio del browser oltre %d MiB", maxMessaggio>>20)
		}
		buf = append(buf, parte...)
		if err == nil {
			return buf[:len(buf)-1], nil
		}
		if !errors.Is(err, bufio.ErrBufferFull) {
			return nil, err
		}
	}
}
