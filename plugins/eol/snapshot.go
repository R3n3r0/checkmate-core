package eol

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"go-va-continous-scanner/plugins/enrich"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"
)

// ---------------------------------------------------------------------------
// Snapshot

func snapshot() (*snapshotDati, error) {
	snapOnce.Do(func() { snap, snapErr = leggiSnapshot(snapshotGz) })
	return snap, snapErr
}

func leggiSnapshot(gz []byte) (*snapshotDati, error) {
	zr, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		return nil, errors.New("tabella EOL embedded illeggibile")
	}
	defer zr.Close()
	var s snapshotDati
	if err := json.NewDecoder(io.LimitReader(zr, 64<<20)).Decode(&s); err != nil {
		return nil, errors.New("tabella EOL embedded non interpretabile")
	}
	if s.Alias == nil {
		s.Alias = map[string]string{}
	}
	if s.Prodotti == nil {
		s.Prodotti = map[string]Prodotto{}
	}
	return &s, nil
}

// ScriviSnapshot produce la tabella embedded (gzip) dai prodotti e dagli
// alias dati.
func ScriviSnapshot(prodotti []*Prodotto, alias map[string]string, generato time.Time) ([]byte, error) {
	s := snapshotDati{Generato: generato.UTC().Truncate(time.Second), Alias: alias, Prodotti: map[string]Prodotto{}}
	for _, p := range prodotti {
		c := *p
		c.Origine, c.Avviso, c.Letto = "", "", time.Time{}
		s.Prodotti[p.Slug] = c
	}
	corpo, err := json.Marshal(s)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	zw, _ := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	if _, err := zw.Write(corpo); err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// ProdottiEmbedded ritorna gli slug della tabella embedded, in ordine.
func ProdottiEmbedded() []string {
	sn, err := snapshot()
	if err != nil {
		return nil
	}
	out := make([]string, 0, len(sn.Prodotti))
	for s := range sn.Prodotti {
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

// Scarica legge un prodotto dalla fonte, senza cache: lo usa il generatore
// della tabella embedded.
func Scarica(ctx context.Context, slug string) (*Prodotto, error) {
	s := strings.ToLower(strings.TrimSpace(slug))
	if !RegexSlug.MatchString(s) {
		return nil, fmt.Errorf("prodotto %q non valido", slug)
	}
	base, err := enrich.BaseURL(EnvURL, urlAPI)
	if err != nil {
		return nil, err
	}
	return scarica(ctx, base, s)
}

// AliasDallaFonte legge l'elenco dei prodotti (/api/v1/products) e ritorna la
// mappa alias -> slug canonico: lo usa il generatore.
func AliasDallaFonte(ctx context.Context) (map[string]string, error) {
	base, err := enrich.BaseURL(EnvURL, urlAPI)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/products", nil)
	if err != nil {
		return nil, errors.New("richiesta non costruibile")
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", userAgent)
	corpo, _, err := enrich.Leggi(enrich.Client(), req, 8<<20)
	if err != nil {
		return nil, err
	}
	var g struct {
		Risultato []struct {
			Nome  string   `json:"name"`
			Alias []string `json:"aliases"`
		} `json:"result"`
	}
	if err := json.Unmarshal(corpo, &g); err != nil {
		return nil, errors.New("elenco dei prodotti non interpretabile")
	}
	out := map[string]string{}
	for _, r := range g.Risultato {
		if !RegexSlug.MatchString(r.Nome) {
			continue
		}
		for _, a := range r.Alias {
			if a = strings.ToLower(a); RegexSlug.MatchString(a) && a != r.Nome {
				out[a] = r.Nome
			}
		}
	}
	return out, nil
}
