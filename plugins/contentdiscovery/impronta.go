package main

import (
	"net/http"
	"net/url"
	"strings"
)

// Risposta e' cio' che di una risposta serve a valutarla.
type Risposta struct {
	Status int
	Header http.Header
	// Corpo sono al massimo maxCorpo byte.
	Corpo []byte
}

// Impronta riassume una risposta per confrontarla con la baseline: status,
// Location e dimensioni del corpo, con la voce richiesta tolta (molte pagine
// 404 ripetono il percorso chiesto).
type Impronta struct {
	Status    int
	Lunghezza int
	Parole    int
	Righe     int
	Location  string
}

// segnaposto sostituisce, nel corpo e nella Location, la voce richiesta.
const segnaposto = "§"

// ImprontaDi calcola l'impronta. parola e' il nome richiesto (senza
// estensione): si toglie solo se lungo almeno 4 caratteri, perche' un nome
// corto come "js" comparirebbe anche nel resto della pagina.
func ImprontaDi(r *Risposta, parola string) Impronta {
	corpo := string(r.Corpo)
	if len(parola) >= 4 {
		corpo = strings.ReplaceAll(corpo, parola, segnaposto)
	}
	return Impronta{
		Status:    r.Status,
		Lunghezza: len(corpo),
		Parole:    len(strings.Fields(corpo)),
		Righe:     strings.Count(corpo, "\n"),
		Location:  normalizzaLocation(r.Header.Get("Location"), parola),
	}
}

func normalizzaLocation(loc, parola string) string {
	loc = strings.TrimSpace(loc)
	if loc == "" {
		return ""
	}
	if u, err := url.Parse(loc); err == nil {
		loc = u.Host + u.Path
		if u.RawQuery != "" {
			loc += "?" + u.RawQuery
		}
	}
	if len(parola) >= 4 {
		loc = strings.ReplaceAll(loc, parola, segnaposto)
	}
	return loc
}

// Simile dice se una risposta e' quella che il server da' a un percorso
// inesistente: stesso status e stessa Location, e un corpo della stessa
// misura (entro il 2%, o 20 byte) o con le stesse parole e righe.
func Simile(a, b Impronta) bool {
	if a.Status != b.Status {
		return false
	}
	if a.Location != "" || b.Location != "" {
		return a.Location == b.Location
	}
	d := a.Lunghezza - b.Lunghezza
	if d < 0 {
		d = -d
	}
	if d <= max(20, b.Lunghezza/50) {
		return true
	}
	return a.Parole == b.Parole && a.Righe == b.Righe
}

// Bloccato riconosce le risposte di un WAF o di un limite di frequenza: 429,
// la challenge di Cloudflare (header cf-mitigated o la sua pagina), le pagine
// di blocco di Incapsula, Sucuri e Akamai, un 503 con Retry-After.
func Bloccato(r *Risposta) bool {
	if r.Status == http.StatusTooManyRequests || r.Header.Get("Cf-Mitigated") != "" {
		return true
	}
	if r.Status == http.StatusServiceUnavailable && r.Header.Get("Retry-After") != "" {
		return true
	}
	if r.Status != http.StatusForbidden && r.Status != http.StatusServiceUnavailable {
		return false
	}
	c := string(r.Corpo)
	srv := strings.ToLower(r.Header.Get("Server"))
	switch {
	case strings.Contains(srv, "cloudflare") && (strings.Contains(c, "cf-chl") || strings.Contains(c, "Just a moment") || strings.Contains(c, "Attention Required")):
		return true
	case strings.Contains(c, "Incapsula incident"), strings.Contains(c, "Sucuri WebSite Firewall"):
		return true
	case strings.Contains(srv, "akamaighost") && strings.Contains(c, "Access Denied"):
		return true
	}
	return false
}
