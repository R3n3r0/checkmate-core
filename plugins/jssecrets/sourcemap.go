package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"mime"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strings"
)

// analizzaScript scarica uno script, lo analizza e segue la sua source map.
// Ritorna false se la scansione deve fermarsi.
func (s *scansione) analizzaScript(ctx context.Context, u *url.URL) bool {
	riga := map[string]any{"script": Pulita(u), "status": 0, "bytes": 0, "secrets": 0, "source_map": ""}
	s.righe = append(s.righe, riga)
	r, err := s.get(ctx, u, s.o.MaxByteScript)
	if err != nil {
		riga["error"] = err.Error()
		s.interrompi("script senza risposta")
		return ctx.Err() == nil
	}
	riga["status"] = r.Status
	if r.Status == http.StatusTooManyRequests || r.Status == http.StatusServiceUnavailable {
		s.interrompi(fmt.Sprintf("il server ha risposto %d", r.Status))
		s.avvisa("il server ha risposto %d: scansione interrotta (aumentare delay_ms)", r.Status)
		return false
	}
	if r.Status != http.StatusOK {
		return true
	}
	riga["bytes"] = len(r.Corpo)
	if r.Troncata {
		s.avvisa("%s oltre %d KiB: analizzato solo in parte", u.EscapedPath(), s.o.MaxByteScript>>10)
	}
	testo := string(r.Corpo)
	riga["secrets"] = s.analizza(testo, Pulita(u))

	if !s.o.SourceMap {
		return true
	}
	ref := riferimentoMappa(testo, r.Header)
	switch {
	case strings.HasPrefix(ref, "data:"):
		if corpo, ok := mappaInline(ref, s.o.MaxMap); ok {
			riga["source_map"] = "inline"
			s.analizzaMappa(corpo, Pulita(u)+"#inline", Pulita(u), false)
		}
		return true
	case ref == "" && s.o.IndovinaMap:
		g := *u
		g.Path, g.RawPath, g.RawQuery = u.Path+".map", "", ""
		return s.scaricaMappa(ctx, &g, u, riga, true)
	case ref != "":
		mu, err := u.Parse(ref)
		if err != nil || (mu.Scheme != "http" && mu.Scheme != "https") {
			return true
		}
		mu.User, mu.Fragment = nil, ""
		if !s.ammesso(mu) {
			s.avvisa("source map di %s su un host non ammesso: non scaricata", u.EscapedPath())
			return true
		}
		return s.scaricaMappa(ctx, mu, u, riga, false)
	}
	return true
}

func (s *scansione) scaricaMappa(ctx context.Context, mu, script *url.URL, riga map[string]any, indovinata bool) bool {
	if s.byte >= s.o.MaxTotale {
		s.saltati[saltoTotale]++
		return true
	}
	r, err := s.get(ctx, mu, s.o.MaxMap)
	if err != nil {
		if indovinata {
			// Una mappa indovinata che non risponde non era stata dichiarata:
			// il controllo vero e' lo script, che c'e'.
			s.avvisa("source map %s non letta: %s", mu.EscapedPath(), err)
			return ctx.Err() == nil
		}
		s.interrompi("source map senza risposta")
		return ctx.Err() == nil
	}
	if r.Status != http.StatusOK || len(r.Corpo) == 0 {
		return true
	}
	if r.Troncata {
		s.avvisa("source map %s oltre %d KiB: non interpretabile per intero", mu.EscapedPath(), s.o.MaxMap>>10)
		return true
	}
	if s.analizzaMappa(r.Corpo, Pulita(mu), Pulita(script), true) {
		riga["source_map"] = Pulita(mu)
	}
	return true
}

// docMappa e' la parte di una source map v3 che serve.
type docMappa struct {
	Versione  int       `json:"version"`
	Sorgenti  []string  `json:"sources"`
	Contenuti []*string `json:"sourcesContent"`
	Mappings  *string   `json:"mappings"`
	Sezioni   []any     `json:"sections"`
}

// analizzaMappa interpreta una source map e ne analizza i sorgenti. Una mappa
// scaricata da una URL diventa un finding source-map; ritorna false se il
// contenuto non e' una source map (un soft-404 HTML, per esempio).
func (s *scansione) analizzaMappa(corpo []byte, luogo, script string, esterna bool) bool {
	var d docMappa
	if json.Unmarshal(corpo, &d) != nil || d.Versione != 3 || (d.Mappings == nil && d.Sezioni == nil) {
		return false
	}
	conContenuti := false
	for i, c := range d.Contenuti {
		if c == nil || *c == "" {
			continue
		}
		conContenuti = true
		nome := ""
		if i < len(d.Sorgenti) {
			nome = nomeSorgente(d.Sorgenti[i])
		}
		s.analizza(*c, luogo+"!"+nome)
	}
	if esterna {
		s.mappe = append(s.mappe, mappa{URL: luogo, Script: script, Sorgenti: len(d.Sorgenti), Contenuti: conContenuti, Byte: len(corpo), Esterna: true})
	}
	return true
}

var controllo = regexp.MustCompile(`[\x00-\x1f\x7f]`)

// nomeSorgente pulisce il nome di un file di una source map (webpack:///...).
func nomeSorgente(n string) string {
	n = controllo.ReplaceAllString(n, "")
	for _, p := range []string{"webpack:///", "webpack://", "vite:///", "file://"} {
		n = strings.TrimPrefix(n, p)
	}
	return tronca(n, 120)
}

var (
	refMappa = regexp.MustCompile(`(?m)[#@]\s*sourceMappingURL\s*=\s*([^\s'"*]+)`)
	soloJS   = regexp.MustCompile(`(?i)javascript|ecmascript|jsx|typescript`)
)

// riferimentoMappa trova la source map di uno script: l'ultimo commento
// sourceMappingURL, o gli header SourceMap e X-SourceMap.
func riferimentoMappa(testo string, h http.Header) string {
	if v := strings.TrimSpace(h.Get("SourceMap")); v != "" {
		return v
	}
	if v := strings.TrimSpace(h.Get("X-SourceMap")); v != "" {
		return v
	}
	coda := testo
	if len(coda) > 4096 {
		coda = coda[len(coda)-4096:]
	}
	m := refMappa.FindAllStringSubmatch(coda, -1)
	if len(m) == 0 {
		return ""
	}
	return m[len(m)-1][1]
}

// mappaInline decodifica una source map in una data: URI.
func mappaInline(ref string, max int64) ([]byte, bool) {
	_, dati, ok := strings.Cut(ref, ",")
	if !ok || !strings.Contains(strings.ToLower(ref[:len(ref)-len(dati)]), ";base64") {
		return nil, false
	}
	if int64(base64.StdEncoding.DecodedLen(len(dati))) > max {
		return nil, false
	}
	b, err := base64.StdEncoding.DecodeString(dati)
	if err != nil {
		return nil, false
	}
	return b, true
}

func eJavaScript(ct, percorso string) bool {
	t, _, _ := mime.ParseMediaType(ct)
	if soloJS.MatchString(t) {
		return true
	}
	e := strings.ToLower(path.Ext(percorso))
	return (t == "" || t == "text/plain" || t == "application/octet-stream") && (e == ".js" || e == ".mjs" || e == ".cjs")
}
