package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
)

// Chiama invia un comando e ne aspetta la risposta. sessione vuota = il
// browser.
func (c *cdp) Chiama(ctx context.Context, sessione, metodo string, parametri any) (json.RawMessage, error) {
	p, err := json.Marshal(parametri)
	if err != nil {
		return nil, err
	}
	if parametri == nil {
		p = []byte("{}")
	}
	ch := make(chan messaggio, 1)
	c.mu.Lock()
	c.prossimo++
	id := c.prossimo
	c.attese[id] = ch
	c.mu.Unlock()
	b, _ := json.Marshal(messaggio{ID: id, Metodo: metodo, Parametri: p, Sessione: sessione})
	c.wmu.Lock()
	_, err = c.w.Write(append(b, 0))
	c.wmu.Unlock()
	if err != nil {
		c.dimentica(id)
		return nil, errCDPChiuso
	}
	select {
	case m := <-ch:
		if m.Errore != nil {
			return nil, fmt.Errorf("%s: %s", metodo, tronca(m.Errore.Messaggio, 200))
		}
		return m.Risultato, nil
	case <-ctx.Done():
		c.dimentica(id)
		return nil, ctx.Err()
	case <-c.chiuso:
		return nil, errCDPChiuso
	}
}

func (c *cdp) dimentica(id int) {
	c.mu.Lock()
	delete(c.attese, id)
	c.mu.Unlock()
}

// Evento aspetta il prossimo evento. Falso a canale chiuso o ctx scaduto.
func (c *cdp) Evento(ctx context.Context) (messaggio, bool) {
	for {
		c.mu.Lock()
		if len(c.coda) > 0 {
			m := c.coda[0]
			c.coda[0] = messaggio{}
			c.coda = c.coda[1:]
			c.mu.Unlock()
			return m, true
		}
		c.mu.Unlock()
		select {
		case <-c.segnale:
		case <-ctx.Done():
			return messaggio{}, false
		case <-c.chiuso:
			// Gli eventi gia' in coda si consumano anche a canale chiuso.
			c.mu.Lock()
			vuota := len(c.coda) == 0
			c.mu.Unlock()
			if vuota {
				return messaggio{}, false
			}
		}
	}
}

// Chiuso dice se il browser ha chiuso il canale.
func (c *cdp) Chiuso() bool {
	select {
	case <-c.chiuso:
		return true
	default:
		return false
	}
}

// decodifica legge il risultato di un comando in dst.
func decodifica(raw json.RawMessage, dst any) error {
	if len(bytes.TrimSpace(raw)) == 0 {
		return errors.New("risposta vuota dal browser")
	}
	return json.Unmarshal(raw, dst)
}
