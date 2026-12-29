package main

import (
	"fmt"
	neturl "net/url"
	"os"
	"sort"
	"strings"

	"go-va-continous-scanner/plugins/consegna"
	"go-va-continous-scanner/plugins/segreti"
)

// EnvLegami e' la variabile con cui l'operatore lega ogni segreto agli host
// a cui puo' essere mandato.
const EnvLegami = "HTTP_SECRET_HOSTS"

// risolviSegreti legge i segreti dall'ambiente e verifica che ognuno sia
// legato all'host della URL. Nessun messaggio contiene un valore.
func (r *richiesta) risolviSegreti() error {
	c := &r.config
	if len(c.HeaderSegreti)+len(c.QuerySegreti) > maxSegreti {
		return fmt.Errorf("secret_headers e secret_query: al massimo %d segreti", maxSegreti)
	}
	usati := map[string]bool{}
	leggi := func(campo, nome string) (string, error) {
		v, err := consegna.Segreto(campo, nome)
		if err != nil {
			return "", err
		}
		nome = strings.TrimSpace(nome)
		if err := LegatoAllHost(nome, r.url.Hostname()); err != nil {
			return "", err
		}
		usati[nome] = true
		r.valori = append(r.valori, v)
		return v, nil
	}
	if strings.TrimSpace(c.BearerEnv) != "" {
		v, err := leggi("bearer_token_env", c.BearerEnv)
		if err != nil {
			return err
		}
		r.bearer = v
	}
	if strings.TrimSpace(c.BasicPassEnv) != "" || strings.TrimSpace(c.BasicUtente) != "" {
		utente := strings.TrimSpace(c.BasicUtente)
		if utente == "" || strings.ContainsAny(utente, ":\r\n") || len(utente) > 200 {
			return fmt.Errorf("basic_user mancante o non valido (niente ':' né a capo)")
		}
		if r.bearer != "" {
			return fmt.Errorf("bearer_token_env e basic_password_env sono alternativi")
		}
		v, err := leggi("basic_password_env", c.BasicPassEnv)
		if err != nil {
			return err
		}
		r.basic = utente + ":" + v
	}
	r.headerSegreti = map[string]string{}
	for _, k := range chiaviOrdinate(c.HeaderSegreti) {
		if !nomeHeader.MatchString(k) {
			return fmt.Errorf("secret_headers: nome %q non valido", consegna.Tronca(k, 40))
		}
		if _, doppio := c.Headers[k]; doppio || headerDoppio(c.Headers, k) {
			return fmt.Errorf("secret_headers: %s compare anche in headers", k)
		}
		if strings.EqualFold(k, "Authorization") && (r.bearer != "" || r.basic != "") {
			return fmt.Errorf("secret_headers: Authorization e' gia' impostato da bearer_token_env o basic_password_env")
		}
		v, err := leggi("secret_headers."+k, c.HeaderSegreti[k])
		if err != nil {
			return err
		}
		r.headerSegreti[k] = v
	}
	if (r.bearer != "" || r.basic != "") && headerDoppio(c.Headers, "Authorization") {
		return fmt.Errorf("headers: Authorization e' gia' impostato da bearer_token_env o basic_password_env")
	}
	r.querySegreti = map[string]string{}
	q := r.url.Query()
	for _, k := range chiaviOrdinate(c.QuerySegreti) {
		if !nomeParametro.MatchString(k) {
			return fmt.Errorf("secret_query: parametro %q non valido", consegna.Tronca(k, 40))
		}
		if q.Has(k) {
			return fmt.Errorf("secret_query: %s compare gia' nella URL", k)
		}
		v, err := leggi("secret_query."+k, c.QuerySegreti[k])
		if err != nil {
			return err
		}
		r.querySegreti[k] = v
	}
	if !r.haSegreti() {
		return nil
	}
	// Con un segreto: niente credenziali nella URL, e https salvo scelta
	// esplicita (un token in chiaro e' un token regalato).
	if r.url.User != nil {
		return fmt.Errorf("la URL non deve contenere credenziali: usa le variabili d'ambiente")
	}
	if r.url.Scheme != "https" && !c.PermettiHTTP {
		return fmt.Errorf("la URL usa http: il segreto viaggerebbe in chiaro. Usa https, oppure allow_insecure_http per un laboratorio")
	}
	return nil
}

// headerDoppio dice se headers ha k, a meno delle maiuscole.
func headerDoppio(headers map[string]string, k string) bool {
	for h := range headers {
		if strings.EqualFold(h, k) {
			return true
		}
	}
	return false
}

func chiaviOrdinate(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// LegatoAllHost verifica che la variabile nome sia legata all'host, in
// PLUGIN_SECRET_HOSTS (plugins/segreti, comune a tutti i plugin) o in
// HTTP_SECRET_HOSTS, la variabile storica di questo nodo, con la stessa
// forma: voci "NOME@host" separate da virgola. A differenza delle liste di
// host dei plugin di consegna, una lista vuota non vuol dire "nessun
// limite": un segreto senza legame non parte.
func LegatoAllHost(nome, host string) error {
	if segreti.LegatoIn(os.Getenv(EnvLegami), nome, host) == nil {
		return nil
	}
	if err := segreti.Legato(nome, host); err != nil {
		return fmt.Errorf("la variabile %s non e' legata all'host %q: l'operatore deve aggiungere %s@%s a %s (o a %s)", nome, segreti.NormalizzaHost(host), nome, segreti.NormalizzaHost(host), segreti.EnvLegami, EnvLegami)
	}
	return nil
}

// oscura toglie da s i valori dei segreti (anche in base64 e nella forma
// che hanno in una query).
func (r richiesta) oscura(s string) string {
	if !r.haSegreti() {
		return s
	}
	segreti := append([]string{}, r.valori...)
	for _, v := range r.valori {
		if q := neturl.QueryEscape(v); q != v {
			segreti = append(segreti, q)
		}
	}
	if r.basic != "" {
		segreti = append(segreti, r.basic)
	}
	return consegna.Oscura(s, segreti...)
}
