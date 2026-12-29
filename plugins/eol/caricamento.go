package eol

import (
	"context"
	"errors"
	"fmt"
	"go-va-continous-scanner/plugins/enrich"
	"strings"
	"time"
)

// ---------------------------------------------------------------------------
// Slug

// Normalizza valida uno slug e lo porta alla forma canonica con la mappa
// degli alias embedded e di quelli imparati.
func Normalizza(slug string) (string, error) {
	s := strings.ToLower(strings.TrimSpace(slug))
	if !RegexSlug.MatchString(s) || strings.Contains(s, "..") {
		return "", fmt.Errorf("prodotto %q non valido (uno slug di endoflife.date, es. nginx, windows-server)", enrich.Tronca(slug, 40))
	}
	muCache.Lock()
	c, ok := alias[s]
	muCache.Unlock()
	if ok {
		return c, nil
	}
	if sn, err := snapshot(); err == nil {
		if c, ok := sn.Alias[s]; ok {
			return c, nil
		}
	}
	return s, nil
}

// ---------------------------------------------------------------------------
// Caricamento

// Leggi ritorna la scheda di un prodotto: dalla cache se piu' giovane di ttl
// (0 = TTLDefault), altrimenti dalla fonte; se la fonte non risponde dalla
// cache scaduta (fino a 30 giorni) o dalla tabella embedded, con un avviso.
// Un prodotto sconosciuto alla fonte e' ErrSconosciuto.
func Leggi(ctx context.Context, slug string, ttl time.Duration) (*Prodotto, error) {
	if ttl == 0 {
		ttl = TTLDefault
	}
	if ttl < time.Minute || ttl > TTLMassimo {
		return nil, fmt.Errorf("TTL della cache EOL fuori scala (1 minuto - %d giorni)", int(TTLMassimo.Hours()/24))
	}
	s, err := Normalizza(slug)
	if err != nil {
		return nil, err
	}
	base, err := enrich.BaseURL(EnvURL, urlAPI)
	if err != nil {
		return nil, err
	}

	muCache.Lock()
	c := cache[s]
	muCache.Unlock()
	if c != nil && adesso().Sub(c.Letto) < ttl {
		return copiaDa(c, OrigineCache, ""), nil
	}

	p, err := scarica(ctx, base, s)
	if err == nil {
		muCache.Lock()
		cache[p.Slug] = p
		if p.Slug != s {
			alias[s] = p.Slug
		}
		muCache.Unlock()
		return copiaDa(p, OrigineRete, ""), nil
	}
	if errors.Is(err, ErrSconosciuto) {
		return nil, fmt.Errorf("%w: %q", ErrSconosciuto, s)
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if c != nil && adesso().Sub(c.Letto) < vecchiaMax {
		return copiaDa(c, OrigineCache, fmt.Sprintf("dati EOL di %s non aggiornati (%v): uso la copia del %s", s, err, c.Letto.UTC().Format(time.RFC3339))), nil
	}
	if sn, serr := snapshot(); serr == nil {
		if p, ok := sn.Prodotti[s]; ok {
			p.Letto = sn.Generato
			return copiaDa(&p, OrigineSnapshot, fmt.Sprintf("endoflife.date non raggiungibile (%v): uso la tabella embedded del %s", err, sn.Generato.UTC().Format("2006-01-02"))), nil
		}
	}
	return nil, fmt.Errorf("dati EOL di %s non disponibili: %v", s, err)
}

// LeggiSnapshot ritorna la scheda dalla tabella embedded, senza rete: per i
// plugin che non devono uscire.
func LeggiSnapshot(slug string) (*Prodotto, error) {
	s, err := Normalizza(slug)
	if err != nil {
		return nil, err
	}
	sn, err := snapshot()
	if err != nil {
		return nil, err
	}
	p, ok := sn.Prodotti[s]
	if !ok {
		return nil, fmt.Errorf("prodotto %q non presente nella tabella EOL embedded", s)
	}
	p.Letto = sn.Generato
	return copiaDa(&p, OrigineSnapshot, ""), nil
}

// copiaDa evita che chi chiama modifichi la cache.
func copiaDa(p *Prodotto, origine, avviso string) *Prodotto {
	c := *p
	c.Cicli = append([]Ciclo{}, p.Cicli...)
	c.Alias = append([]string{}, p.Alias...)
	c.Origine, c.Avviso = origine, avviso
	return &c
}

// Azzera dimentica cache e alias imparati (per i test).
func Azzera() {
	muCache.Lock()
	cache = map[string]*Prodotto{}
	alias = map[string]string{}
	muCache.Unlock()
}
