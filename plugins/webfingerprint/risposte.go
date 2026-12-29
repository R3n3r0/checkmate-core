package main

import (
	"net/url"
	"strings"

	"go-va-continous-scanner/plugins/httpresp"
)

// rispostaCatturata e' il payload della porta responses, condiviso in
// plugins/httpresp: cosi' detect lo consuma allo stesso modo di web-crawl.
type rispostaCatturata = httpresp.Risposta

// catturaRisposta conserva la pagina analizzata per la porta responses, se e'
// accesa. Il corpo e' gia' limitato a maxCorpo dal fetch; qui si marca solo se
// risultava troncato.
func (a *analisi) catturaRisposta(u *url.URL, r *risposta) {
	if !a.o.EmettiRisposte || r == nil || u == nil {
		return
	}
	rc := rispostaCatturata{
		URL:      u.String(),
		Status:   r.Status,
		Tipo:     tipoMedia(r.Header.Get("Content-Type")),
		Corpo:    string(r.Corpo),
		Troncata: int64(len(r.Corpo)) >= int64(maxCorpo),
	}
	if len(r.Header) > 0 {
		rc.Header = map[string][]string(r.Header)
	}
	a.risposte = append(a.risposte, rc)
}

// tipoMedia estrae il media type dall'header Content-Type (senza parametri).
func tipoMedia(ct string) string {
	if i := strings.IndexByte(ct, ';'); i >= 0 {
		ct = ct[:i]
	}
	return strings.ToLower(strings.TrimSpace(ct))
}
