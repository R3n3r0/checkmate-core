package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net/url"
	"path"
	"slices"
	"strings"
	"sync"
)

// directory calibra la baseline di una directory e ne prova le voci.
// Ritorna i percorsi trovati e quante prove non hanno avuto risposta.
func (s *scanner) directory(ctx context.Context, d directory) ([]Trovato, int, error) {
	prove := s.prove(d.path)
	bl, err := s.calibra(ctx, d.path, prove)
	if err != nil {
		return nil, 0, err
	}
	esiti := make([]*Trovato, len(prove))
	errati := make([]bool, len(prove))
	lavoro := make(chan int)
	var wg sync.WaitGroup
	for w := 0; w < min(s.paralleli, len(prove)); w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range lavoro {
				t, err := s.valuta(ctx, prove[i], bl)
				if errors.Is(err, errBlocco) && ctx.Err() == nil {
					// Una regola del WAF su questo percorso: non e' una
					// risposta del sito, ma nemmeno un errore.
					s.annotaBloccato(prove[i].path)
					continue
				}
				if err != nil {
					errati[i] = true
					continue
				}
				if t != nil {
					t.Profondita = d.profondita
					esiti[i] = t
				}
			}
		}()
	}
	for i := range prove {
		if ctx.Err() != nil {
			errati[i] = true
			continue
		}
		lavoro <- i
	}
	close(lavoro)
	wg.Wait()
	var out []Trovato
	falliti := 0
	visti := map[string]bool{}
	for i, t := range esiti {
		if errati[i] {
			falliti++
		}
		if t != nil && !visti[t.Path] {
			visti[t.Path] = true
			out = append(out, *t)
		}
	}
	return out, falliti, nil
}

// prove espande le voci per una directory: la voce, e per quelle senza
// estensione ne' barra finale anche voce.ext per ogni estensione.
func (s *scanner) prove(dir string) []prova {
	var out []prova
	visti := map[string]bool{}
	aggiungi := func(p string, v Voce) {
		if visti[p] || s.escluso(p) {
			return
		}
		visti[p] = true
		nome := path.Base(strings.TrimSuffix(p, "/"))
		gruppo := ""
		switch {
		case strings.HasSuffix(p, "/"):
			gruppo = "/"
		case path.Ext(nome) != "":
			gruppo = strings.ToLower(path.Ext(nome))
			nome = strings.TrimSuffix(nome, path.Ext(nome))
		}
		out = append(out, prova{path: p, voce: v, gruppo: gruppo, parola: nome})
	}
	for _, v := range s.voci {
		p := dir + v.Percorso
		aggiungi(p, v)
		if strings.HasSuffix(v.Percorso, "/") || path.Ext(v.Percorso) != "" {
			continue
		}
		for _, e := range s.estensioni {
			aggiungi(p+"."+e, v)
		}
	}
	return out
}

func (s *scanner) escluso(p string) bool {
	rel := strings.TrimPrefix(p, s.base.Path)
	for _, e := range s.esclusi {
		if strings.HasPrefix(rel, e) || strings.HasPrefix(p, e) {
			return true
		}
	}
	return false
}

// calibra chiede, per ogni gruppo di estensione presente nella directory, un
// percorso casuale che certamente non esiste. Senza estensione e directory si
// calibrano sempre: servono anche ai redirect verso la barra finale.
func (s *scanner) calibra(ctx context.Context, dir string, prove []prova) (map[string]Impronta, error) {
	gruppi := []string{"", "/"}
	for _, p := range prove {
		if !slices.Contains(gruppi, p.gruppo) {
			gruppi = append(gruppi, p.gruppo)
		}
	}
	bl := map[string]Impronta{}
	for _, g := range gruppi {
		var buf [6]byte
		if _, err := rand.Read(buf[:]); err != nil {
			return nil, err
		}
		token := "cm" + hex.EncodeToString(buf[:]) + "x"
		s.baseline.Add(1)
		r, err := s.richiedi(ctx, dir+token+g)
		if errors.Is(err, errBlocco) && g != "" && ctx.Err() == nil {
			// Il WAF blocca l'estensione (.bak, .sql) anche su un nome
			// casuale: le voci di quel gruppo si confrontano con la baseline
			// senza estensione, e quelle bloccate si annotano.
			s.bloccatiMu.Lock()
			if !slices.Contains(s.estBloccate, g) {
				s.estBloccate = append(s.estBloccate, g)
			}
			s.bloccatiMu.Unlock()
			continue
		}
		if err != nil {
			return nil, err
		}
		bl[g] = ImprontaDi(r, token)
	}
	for _, g := range gruppi {
		if _, ok := bl[g]; !ok {
			bl[g] = bl[""]
		}
	}
	return bl, nil
}

// versoBarra dice se loc rimanda allo stesso path con la barra finale.
func (s *scanner) versoBarra(p, loc string) bool {
	u, err := url.Parse(strings.TrimSpace(loc))
	if err != nil || (u.Host != "" && !strings.EqualFold(u.Host, s.base.Host)) {
		return false
	}
	return s.base.ResolveReference(u).Path == p+"/"
}

// risolvi rende assoluta la Location, senza credenziali, query ne'
// frammento: possono contenere token di sessione.
func (s *scanner) risolvi(loc string) string {
	u, err := url.Parse(strings.TrimSpace(loc))
	if err != nil {
		return ""
	}
	u = s.base.ResolveReference(u)
	return tronca((&url.URL{Scheme: u.Scheme, Host: u.Host, Path: u.Path}).String(), 300)
}

func (s *scanner) url(p string) string {
	return (&url.URL{Scheme: s.base.Scheme, Host: s.base.Host, Path: p}).String()
}

func tipo(r *Risposta) string {
	t, _, _ := strings.Cut(r.Header.Get("Content-Type"), ";")
	return tronca(strings.TrimSpace(t), 80)
}
