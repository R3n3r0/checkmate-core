// Package httpresp e' il payload della porta responses: una risposta HTTP
// conservata perche' un altro nodo la analizzi senza rifare la richiesta.
//
// E' il contratto condiviso fra i fetcher web che la emettono (web-crawl,
// http-exposure, web-fingerprint, web-misconfig, http-headers) e il
// consumatore detect, che la riceve come JSON. Un solo tipo, cosi' la forma
// non va alla deriva fra i plugin. I valori dei cookie restano negli header:
// chi consuma la porta e' un plugin dell'operatore, non un dato verso l'esterno.
package httpresp

// Risposta e' una risposta HTTP catturata per la porta responses.
type Risposta struct {
	URL      string              `json:"url"`
	Status   int                 `json:"status"`
	Tipo     string              `json:"content_type,omitempty"`
	Header   map[string][]string `json:"headers,omitempty"`
	Corpo    string              `json:"body,omitempty"`
	Troncata bool                `json:"truncated,omitempty"`
}
