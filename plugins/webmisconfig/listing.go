package main

import (
	"context"
	"net/http"
	"regexp"
	"strings"

	"go-va-continous-scanner/plugincontract"
)

// --- directory listing ----------------------------------------------------

type firmaListing struct {
	Nome string
	Re   *regexp.Regexp
}

var firmeListing = []firmaListing{
	{"apache-nginx-autoindex", regexp.MustCompile(`(?i)<title>\s*Index of /`)},
	{"apache-nginx-autoindex", regexp.MustCompile(`(?i)<h1>\s*Index of /`)},
	{"python-http-server", regexp.MustCompile(`(?i)<title>\s*Directory listing for /`)},
	{"tomcat", regexp.MustCompile(`(?i)<title>\s*Directory Listing For \[?/`)},
	{"iis", regexp.MustCompile(`\[To Parent Directory\]`)},
	{"jetty", regexp.MustCompile(`(?i)<title>\s*Directory: /`)},
}

var linkListing = regexp.MustCompile(`(?i)<a\s+href="([^"?#]{1,300})"`)

// RiconosciListing dice se la risposta e' un indice di directory generato dal
// server, e di quale tipo.
func RiconosciListing(r *Risposta) (bool, string) {
	if r.Status != http.StatusOK {
		return false, ""
	}
	t := r.testo()
	for _, f := range firmeListing {
		if f.Re.MatchString(t) {
			return true, f.Nome
		}
	}
	return false, ""
}

// vociListing ritorna i primi nomi elencati, senza la voce che risale.
func vociListing(t string) ([]string, int) {
	var voci []string
	totale := 0
	for _, m := range linkListing.FindAllStringSubmatch(t, -1) {
		v := m[1]
		// La voce che risale alla directory superiore non e' un file.
		if v == "../" || v == ".." || v == "/" || strings.HasSuffix(v, "/../") {
			continue
		}
		totale++
		if len(voci) < maxVociListing {
			voci = append(voci, tronca(v, maxLunghezzaVoce))
		}
	}
	return voci, totale
}

// listing cerca l'indice sulla base e sulle directory comuni. Se la pagina
// della baseline ha la stessa firma, il server risponde cosi' a tutto e la
// firma non prova nulla.
func (s *scanner) listing(ctx context.Context, asset string, b *Risposta) []Esito {
	if ok, _ := RiconosciListing(b); ok {
		return []Esito{{Controllo: keyListing + "*", Status: b.Status, Stato: "inconclusive",
			Nota: "la firma del directory listing compare anche per un percorso inesistente"}}
	}
	percorsi := append([]string{"/"}, DirectoryComuni...)
	out := make([]Esito, 0, len(percorsi))
	for _, p := range percorsi {
		key := keyListing + p
		if ctx.Err() != nil {
			out = append(out, Esito{Controllo: key, Stato: "error", Nota: "tempo scaduto prima del controllo"})
			continue
		}
		r, err := s.richiedi(ctx, http.MethodGet, s.destinazione(p, false), nil)
		if err != nil {
			out = append(out, errore(key, err))
			continue
		}
		out = append(out, ValutaListing(asset, p, r))
	}
	return out
}

// ValutaListing esamina la risposta di una directory.
func ValutaListing(asset, percorso string, r *Risposta) Esito {
	key := keyListing + percorso
	e := Esito{Controllo: key, Status: r.Status, Stato: "ok"}
	ok, firma := RiconosciListing(r)
	if !ok {
		return e
	}
	voci, totale := vociListing(r.testo())
	if voci == nil {
		voci = []string{}
	}
	e.Stato = "found"
	e.Finding = nuovoFinding(asset, key, plugincontract.SeverityMedium,
		"Directory listing attivo ("+percorso+")",
		"Il server genera l'elenco dei file della directory: chiunque vede anche i file non linkati (backup, copie, caricamenti). Disattivare l'indice automatico (Options -Indexes in Apache, autoindex off in nginx) o mettere una pagina indice.",
		map[string]any{"status": r.Status, "path": percorso, "signature": firma, "entries": voci, "entries_total": totale, "method": http.MethodGet},
		riferimentoList)
	return e
}
