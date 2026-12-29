package main

import (
	"mime"
	"strings"
)

// Key dei finding. Restano le stesse da un run all'altro: cio' che cambia
// (origini, metodi, firme) va nelle evidenze.
const (
	keyCORSRiflessa   = "cors-reflected-origin"
	keyCORSNull       = "cors-null-origin"
	keyCORSWildcard   = "cors-wildcard-credentials"
	keyMetodi         = "methods-allowed"
	keyTrace          = "trace-enabled"
	keyListing        = "directory-listing:" // seguito dal percorso
	keySecurityTxt    = "security-txt"
	keyPaginaErrore   = "error-page-verbose"
	maxVociListing    = 10
	maxVersioni       = 5
	maxLunghezzaVoce  = 120
	percorsoSecurity  = "/.well-known/security.txt"
	headerMarcatore   = "X-Checkmate-Trace"
	riferimentoCORS   = "https://portswigger.net/web-security/cors"
	riferimentoTrace  = "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/06-Test_HTTP_Methods"
	riferimentoList   = "https://cwe.mitre.org/data/definitions/548.html"
	riferimentoErrori = "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/08-Testing_for_Error_Handling/01-Testing_For_Improper_Error_Handling"
)

// DirectoryComuni sono le directory, sotto la base, in cui si cerca il
// directory listing oltre alla base stessa. La lista e' fissa.
var DirectoryComuni = []string{"/uploads/", "/images/", "/files/", "/static/", "/assets/", "/backup/", "/media/", "/downloads/"}

// metodiPericolosi sono i metodi che, se dichiarati in Allow, meritano una
// verifica: scrivono sul server (PUT, DELETE, WebDAV) o rispediscono la
// richiesta (TRACE, TRACK). Nessuno di questi viene inviato, tranne TRACE.
var metodiPericolosi = map[string]bool{
	"PUT": true, "DELETE": true, "TRACE": true, "TRACK": true, "CONNECT": true,
	"PROPFIND": true, "PROPPATCH": true, "MKCOL": true, "COPY": true, "MOVE": true, "LOCK": true, "UNLOCK": true,
}

// --- utilita' -------------------------------------------------------------

func tipoMedia(r *Risposta) string {
	ct, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil {
		return ""
	}
	return strings.ToLower(ct)
}

// html dice se la risposta e' una pagina HTML: per tipo o per contenuto.
func html(r *Risposta) bool {
	if tipoMedia(r) == "text/html" {
		return true
	}
	inizio := strings.ToLower(strings.TrimSpace(string(r.Corpo[:min(len(r.Corpo), 512)])))
	return strings.HasPrefix(inizio, "<!doctype html") || strings.HasPrefix(inizio, "<html") || strings.Contains(inizio, "<head>")
}
