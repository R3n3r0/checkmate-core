package main

import (
	"context"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"strings"

	"golang.org/x/net/publicsuffix"

	"go-va-continous-scanner/plugins/httpcore"
	"go-va-continous-scanner/plugins/netguard"
)

// Motivi per cui uno script non viene scaricato.
const (
	saltoTerzi   = "third_party"
	saltoLimite  = "max_scripts"
	saltoTotale  = "max_total_mb"
	saltoDoppio  = "duplicate"
	saltoInvalid = "invalid"
)

type trovato struct {
	c          Corrispondenza
	chiave     string
	luoghi     []string
	occorrenze int
}

type mappa struct {
	URL       string
	Script    string
	Sorgenti  int
	Contenuti bool
	Byte      int
	Esterna   bool
}

type scansione struct {
	o      opzioni
	b      obiettivo
	client *httpcore.Client

	dominio   string // eTLD+1 del sito
	richieste int
	byte      int64
	errore    string
	// completo e' false se anche un solo script o mappa da analizzare non ha
	// avuto risposta: i finding di quello script risulterebbero risolti.
	completo   bool
	incompleto string

	segreti  map[string]*trovato
	ordine   []string
	mappe    []mappa
	righe    []map[string]any
	endpoint map[string]bool
	host     map[string]bool
	saltati  map[string]int
	avvisi   []string
}

func nuovaScansione(o opzioni, b obiettivo) *scansione {
	s := &scansione{o: o, b: b, completo: true, segreti: map[string]*trovato{}, endpoint: map[string]bool{},
		host: map[string]bool{}, saltati: map[string]int{}}
	s.dominio = registrabile(b.Sito.Hostname())
	// I redirect restano fra gli host ammessi (eTLD+1 del sito piu' la CDN
	// allowlist): un redirect verso un terzo porterebbe a scaricare codice di
	// qualcun altro. L'ambito e' un insieme fisso, non dipende dall'origine
	// della singola richiesta: quindi RedirectScopo con s.ammesso, non
	// RedirectStessoSito (che userebbe l'origine via[0]).
	s.client = httpcore.New(httpcore.Options{
		RootCAs:        radiciTLS,
		InsecureTLS:    o.Insicuro,
		MaxHeaderBytes: maxHeader,
		UserAgent:      userAgent,
		RequestTimeout: timeoutRichiesta,
		Redirect:       httpcore.RedirectScopo,
		InAmbito:       s.ammesso,
		MaxRedirect:    maxRedirect,
	})
	return s
}

// registrabile ritorna il dominio registrabile (eTLD+1); per un IP o un nome
// senza suffisso pubblico, il nome stesso.
func registrabile(host string) string {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if _, err := netip.ParseAddr(host); err == nil {
		return host
	}
	d, err := publicsuffix.EffectiveTLDPlusOne(host)
	if err != nil {
		return host
	}
	return d
}

func (s *scansione) stessoSito(host string) bool {
	return registrabile(host) == s.dominio
}

// ammesso dice se da quell'host si puo' scaricare: lo stesso sito o un CDN
// in allowlist.
func (s *scansione) ammesso(u *url.URL) bool {
	return (u.Scheme == "http" || u.Scheme == "https") && (s.stessoSito(u.Hostname()) || inAllowlist(s.o.CDN, u.Hostname()))
}

func (s *scansione) avvisa(format string, a ...any) {
	if len(s.avvisi) < maxAvvisi {
		s.avvisi = append(s.avvisi, fmt.Sprintf(format, a...))
	}
}

func (s *scansione) interrompi(motivo string) {
	if s.completo {
		s.completo, s.incompleto = false, motivo
	}
}

func (s *scansione) esegui(ctx context.Context) {
	var script []*url.URL
	if s.b.Pagina != nil {
		r, err := s.get(ctx, s.b.Pagina, maxCorpoPagina)
		if err != nil {
			s.errore = fmt.Sprintf("richiesta a %s fallita: %s", netguard.Oscura(s.b.Pagina.String()), err)
			s.interrompi("pagina non raggiungibile")
			return
		}
		if r.Status == http.StatusTooManyRequests || r.Status == http.StatusServiceUnavailable {
			s.errore = fmt.Sprintf("la pagina ha risposto %d", r.Status)
			s.interrompi("pagina non disponibile")
			return
		}
		if eJavaScript(r.Header.Get("Content-Type"), s.b.Pagina.Path) {
			// La URL e' gia' uno script.
			script = []*url.URL{s.b.Pagina}
		} else {
			if r.Status != http.StatusOK {
				s.avvisa("la pagina ha risposto %d", r.Status)
			}
			s.analizza(string(r.Corpo), "page:"+Pulita(s.b.Pagina))
			script = scriptDellaPagina(r.Corpo, r.Finale)
		}
	} else {
		script = s.b.Script
	}

	visti := map[string]bool{}
	scaricati := 0
	for _, u := range script {
		if ctx.Err() != nil {
			s.interrompi("tempo scaduto")
			break
		}
		k := Pulita(u) + "?" + u.RawQuery
		switch {
		case visti[k]:
			s.saltati[saltoDoppio]++
			continue
		case !s.ammesso(u):
			s.saltati[saltoTerzi]++
			continue
		case scaricati >= s.o.MaxScript:
			s.saltati[saltoLimite]++
			continue
		case s.byte >= s.o.MaxTotale:
			s.saltati[saltoTotale]++
			continue
		}
		visti[k] = true
		scaricati++
		if !s.analizzaScript(ctx, u) {
			break
		}
	}
	if s.saltati[saltoTotale] > 0 {
		s.avvisa("limite di %d MiB raggiunto: %d script non scaricati", s.o.MaxTotale>>20, s.saltati[saltoTotale])
	}
}
