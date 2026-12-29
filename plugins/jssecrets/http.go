package main

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"time"

	"go-va-continous-scanner/plugins/httpcore"
)

type risposta struct {
	Status   int
	Header   http.Header
	Corpo    []byte
	Troncata bool
	Finale   *url.URL
}

func (s *scansione) get(ctx context.Context, u *url.URL, max int64) (*risposta, error) {
	if s.richieste > 0 && s.o.Pausa > 0 {
		t := time.NewTimer(s.o.Pausa)
		select {
		case <-ctx.Done():
			t.Stop()
			return nil, errors.New(pulisci(ctx.Err()))
		case <-t.C:
		}
	}
	s.richieste++
	resp, err := s.client.Fetch(ctx, httpcore.Request{Method: http.MethodGet, URL: u.String(), MaxBody: max})
	if resp == nil {
		if err != nil {
			return nil, errors.New(pulisci(err))
		}
		return nil, errors.New("nessuna risposta")
	}
	r := &risposta{Status: resp.Status, Header: resp.Header, Finale: resp.Finale}
	// Come prima: solo su 200 si tiene il corpo. Per il resto (404, 429/503...)
	// il corpo non serve; il 429/503 lo gestisce il chiamante guardando lo
	// status.
	if resp.Status != http.StatusOK {
		return r, nil
	}
	s.byte += resp.Byte
	r.Corpo = resp.Body
	r.Troncata = resp.Troncata
	return r, nil
}
