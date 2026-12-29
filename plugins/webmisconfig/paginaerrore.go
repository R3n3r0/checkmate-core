package main

import (
	"net/http"
	"regexp"
	"sort"

	"go-va-continous-scanner/plugincontract"
)

// --- pagine di errore -----------------------------------------------------

type firmaErrore struct {
	Nome string
	Re   *regexp.Regexp
	// Debug: la pagina mostra codice, stack o variabili (medium); senza, solo
	// il nome del framework (low).
	Debug bool
}

var firmeErrore = []firmaErrore{
	{"python-traceback", regexp.MustCompile(`Traceback \(most recent call last\)`), true},
	{"java-stacktrace", regexp.MustCompile(`(?m)^\s*at (?:java|javax|jakarta|org|com|sun)\.[A-Za-z0-9_$.]{1,200}\([A-Za-z0-9_$]{1,100}\.java:\d+\)`), true},
	{"java-exception", regexp.MustCompile(`\b(?:java|javax|jakarta)\.[a-z]+(?:\.[A-Za-z]+){0,5}\.[A-Za-z]*Exception\b`), true},
	{"dotnet-stacktrace", regexp.MustCompile(`(?m)^\s*at [A-Za-z0-9_.]{1,200}\([^)]{0,200}\) in [^\n]{1,300}:line \d+`), true},
	{"aspnet-error-page", regexp.MustCompile(`Server Error in '[^']{0,200}' Application`), true},
	{"php-error", regexp.MustCompile(`(?i)<b>(?:Fatal error|Warning|Parse error|Notice|Deprecated)</b>:[^\n]{0,500} on line <b>\d+</b>`), true},
	{"django-debug", regexp.MustCompile(`DEBUG = True`), true},
	{"laravel-debug", regexp.MustCompile(`(?i)Whoops, looks like something went wrong|Illuminate\\`), true},
	{"symfony-debug", regexp.MustCompile(`Symfony\\Component\\|sf-dump`), true},
	{"rails-debug", regexp.MustCompile(`Rails\.root:|Action Controller: Exception caught`), true},
	{"werkzeug-debugger", regexp.MustCompile(`Werkzeug Debugger|The debugger caught an exception`), true},
	{"node-stacktrace", regexp.MustCompile(`(?m)^\s*at [^\n]{1,200}\((?:/|[A-Za-z]:\\)[^\n]{1,300}\.js:\d+:\d+\)`), true},
	{"go-panic", regexp.MustCompile(`goroutine \d+ \[running\]:`), true},
	{"spring-whitelabel", regexp.MustCompile(`Whitelabel Error Page`), false},
}

// versioneServer trova "prodotto/versione" nel corpo della pagina, come nel
// piede delle pagine di errore di Apache, nginx, Tomcat, IIS.
var versioneServer = regexp.MustCompile(`\b(Apache Tomcat|Apache|nginx|Microsoft-IIS|Jetty|LiteSpeed|openresty|PHP|Express|Werkzeug|gunicorn|Phusion Passenger|WildFly|JBoss|GlassFish|Caddy|lighttpd)/(\d+(?:\.\d+){0,3})`)

// ValutaPaginaErrore esamina la risposta al percorso inesistente.
func ValutaPaginaErrore(asset string, r *Risposta) Esito {
	e := Esito{Controllo: keyPaginaErrore, Status: r.Status, Stato: "ok"}
	t := r.testo()
	var firme []string
	debug := false
	visti := map[string]bool{}
	for _, f := range firmeErrore {
		if !visti[f.Nome] && f.Re.MatchString(t) {
			visti[f.Nome] = true
			firme = append(firme, f.Nome)
			debug = debug || f.Debug
		}
	}
	var versioni []string
	vv := map[string]bool{}
	for _, m := range versioneServer.FindAllStringSubmatch(t, -1) {
		v := m[1] + "/" + m[2]
		if !vv[v] && len(versioni) < maxVersioni {
			vv[v] = true
			versioni = append(versioni, v)
		}
	}
	if len(firme) == 0 && len(versioni) == 0 {
		return e
	}
	sort.Strings(versioni)
	if firme == nil {
		firme = []string{}
	}
	if versioni == nil {
		versioni = []string{}
	}
	e.Stato = "found"
	sev := plugincontract.SeverityLow
	titolo := "Pagina di errore che rivela software e versioni"
	dettaglio := "La pagina di errore indica il framework o il server con la versione: aiuta chi cerca vulnerabilita' note. Sostituire le pagine di errore predefinite con pagine generiche."
	if debug {
		sev = plugincontract.SeverityMedium
		titolo = "Pagina di errore con stack trace o modalita' debug"
		dettaglio = "La pagina di errore mostra uno stack trace o la pagina di debug del framework: rivela percorsi, librerie, versioni e a volte variabili e configurazione. Disattivare la modalita' debug in produzione e mostrare pagine di errore generiche."
	}
	e.Finding = nuovoFinding(asset, keyPaginaErrore, sev, titolo, dettaglio,
		map[string]any{"status": r.Status, "signatures": firme, "versions": versioni, "method": http.MethodGet},
		riferimentoErrori)
	return e
}
