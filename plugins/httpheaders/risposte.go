package main

import (
	"net/url"
	"strings"

	"go-va-continous-scanner/plugins/httpcore"
	"go-va-continous-scanner/plugins/httpresp"
)

// rispostaCatturata e' il payload della porta responses, condiviso in
// plugins/httpresp: cosi' detect lo consuma allo stesso modo di web-crawl.
type rispostaCatturata = httpresp.Risposta

// catturaRisposta costruisce la risposta per la porta responses dalla risposta
// httpcore. URL e' quella finale (dopo gli eventuali redirect).
func catturaRisposta(finale *url.URL, resp *httpcore.Response) *rispostaCatturata {
	if resp == nil {
		return nil
	}
	u := ""
	if finale != nil {
		u = finale.String()
	}
	rc := &rispostaCatturata{
		URL:      u,
		Status:   resp.Status,
		Tipo:     tipoMedia(resp.Header.Get("Content-Type")),
		Corpo:    string(resp.Body),
		Troncata: int64(len(resp.Body)) >= int64(maxCorpo),
	}
	if len(resp.Header) > 0 {
		rc.Header = map[string][]string(resp.Header)
	}
	return rc
}

// tipoMedia estrae il media type dall'header Content-Type (senza parametri).
func tipoMedia(ct string) string {
	if i := strings.IndexByte(ct, ';'); i >= 0 {
		ct = ct[:i]
	}
	return strings.ToLower(strings.TrimSpace(ct))
}
