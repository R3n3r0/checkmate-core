package main

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

var (
	errTetto  = errors.New("max_requests raggiunto")
	errFermo  = errors.New("scansione fermata")
	errBlocco = errors.New("risposta di blocco del sito o del WAF")
)

// Trovato e' un percorso che risponde in modo diverso da uno inesistente.
type Trovato struct {
	Path      string
	URL       string
	Status    int
	Lunghezza int
	Tipo      string
	Categoria string
	// Esito: ok, listing, protected, redirect, server-error.
	Esito      string
	Location   string
	Titolo     string
	Noto       bool
	Profondita int
}

// prova e' una richiesta da fare: il path assoluto, la voce da cui viene, il
// gruppo di baseline ("" senza estensione, "/" directory, ".ext") e il nome
// da togliere dal corpo.
type prova struct {
	path   string
	voce   Voce
	gruppo string
	parola string
}

type scanner struct {
	base       *url.URL
	client     *http.Client
	voci       []Voce
	estensioni []string
	esclusi    []string
	ricorsione int
	paralleli  int
	rate       int
	massimo    int
	noti       map[string]bool

	richieste   atomic.Int64
	blocchi     atomic.Int64
	consecutivi atomic.Int64
	bloccatiMu  sync.Mutex
	bloccati    []string
	// estBloccate sono le estensioni la cui calibrazione e' stata bloccata.
	estBloccate []string
	errori      atomic.Int64
	baseline    atomic.Int64
	tick        <-chan time.Time
	ferma       context.CancelFunc
	motivoMu    sync.Mutex
	motivo      string
}

func (s *scanner) fermati(motivo string) {
	s.motivoMu.Lock()
	if s.motivo == "" {
		s.motivo = motivo
	}
	s.motivoMu.Unlock()
	s.ferma()
}

func (s *scanner) annotaBloccato(p string) {
	s.bloccatiMu.Lock()
	defer s.bloccatiMu.Unlock()
	s.bloccati = append(s.bloccati, strings.TrimPrefix(p, s.base.Path))
}

func (s *scanner) motivoStop() string {
	s.motivoMu.Lock()
	defer s.motivoMu.Unlock()
	return s.motivo
}

// directory da esplorare in coda: il path assoluto e la sua profondita'.
type directory struct {
	path       string
	profondita int
}
