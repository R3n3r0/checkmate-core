package main

import (
	"net/url"
	"regexp"
)

// Fonti di una URL.
const (
	fontePartenza = "start"
	fonteLink     = "link"
	fonteSitemap  = "sitemap"
	fonteRobots   = "robots"
	fonteForm     = "form"
	fonteWayback  = "wayback"
	fonteRedirect = "redirect"
)

// Motivi per cui una URL dello stesso host non viene visitata.
const (
	saltoRobots     = "robots"
	saltoEsclusa    = "exclude"
	saltoAzione     = "action"
	saltoModello    = "template"
	saltoProfondita = "depth"
	saltoStatico    = "static"
	saltoLimite     = "max_pages"
)

// azione riconosce le URL che, visitate con una GET, possono fare qualcosa:
// uscire dalla sessione, cancellare, disiscrivere. Vale su percorso e query.
var azione = regexp.MustCompile(`(?i)(?:^|[/_.\-=?&])(logout|log-out|logoff|log-off|signout|sign-out|sign_out|disconnect|delete|remove|destroy|unsubscribe|deactivate|revoke|cancel-subscription)(?:$|[/_.\-?&=])`)

// estensioniStatiche sono le risorse che non sono pagine: si registrano negli
// endpoint ma non si scaricano.
var estensioniStatiche = map[string]bool{
	".png": true, ".jpg": true, ".jpeg": true, ".gif": true, ".webp": true, ".svg": true, ".ico": true, ".bmp": true,
	".tif": true, ".tiff": true, ".avif": true, ".woff": true, ".woff2": true, ".ttf": true, ".otf": true, ".eot": true,
	".mp4": true, ".webm": true, ".mp3": true, ".wav": true, ".ogg": true, ".avi": true, ".mov": true, ".pdf": true,
	".zip": true, ".gz": true, ".tgz": true, ".rar": true, ".7z": true, ".tar": true, ".exe": true, ".dmg": true,
	".iso": true, ".bin": true, ".msi": true, ".apk": true, ".css": true, ".js": true, ".mjs": true, ".map": true,
	".doc": true, ".docx": true, ".xls": true, ".xlsx": true, ".ppt": true, ".pptx": true, ".csv": true,
}

// Pagina e' una pagina visitata.
type Pagina struct {
	URL        string `json:"url"`
	Status     int    `json:"status"`
	Profondita int    `json:"depth"`
	Titolo     string `json:"title,omitempty"`
	Tipo       string `json:"content_type,omitempty"`
	Modello    string `json:"template"`
	Fonte      string `json:"source"`
	// Errore se la richiesta non ha avuto risposta.
	Errore string `json:"error,omitempty"`
	// Finale e' la URL di arrivo dopo i redirect, se diversa.
	Finale string `json:"final_url,omitempty"`
}

// Form e' un form trovato in una pagina. Dei campi si tengono nome e tipo,
// mai il valore (un campo hidden puo' contenere un token CSRF).
type Form struct {
	Pagina string  `json:"page"`
	Action string  `json:"action"`
	Metodo string  `json:"method"`
	Campi  []Campo `json:"inputs"`
	Login  bool    `json:"login"`
	Upload bool    `json:"upload"`
}

// Campo e' un campo di un form.
type Campo struct {
	Nome string `json:"name"`
	Tipo string `json:"type"`
}

// Endpoint e' una URL dello stesso host conosciuta, visitata o no.
type Endpoint struct {
	URL       string   `json:"url"`
	Metodo    string   `json:"method,omitempty"`
	Parametri []string `json:"params,omitempty"`
	Fonti     []string `json:"sources"`
	Visitata  bool     `json:"visited"`
	Salto     string   `json:"skipped,omitempty"`
}

type elemento struct {
	u     *url.URL
	prof  int
	fonte string
}
