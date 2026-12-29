package main

import "go-va-continous-scanner/plugins/httpresp"

// maxTotaleRisposte e' il tetto ai byte di corpo catturati per la porta
// responses: oltre non si cattura piu'. I controlli sono pochi e ogni corpo e'
// gia' tagliato a maxCorpo; e' una difesa contro payload fuori scala.
const maxTotaleRisposte = 24 << 20

// rispostaCatturata e' il payload della porta responses, condiviso in
// plugins/httpresp: cosi' detect lo consuma allo stesso modo di web-crawl.
type rispostaCatturata = httpresp.Risposta

// catturaRisposta conserva una risposta GET per la porta responses, se e'
// accesa e c'e' budget. Dedup per URL: un controllo come CORS rifa' la stessa
// GET con Origin diversi, ma a detect basta una copia della pagina.
func (s *scanner) catturaRisposta(url string, r *Risposta) {
	if !s.emettiRisposte || r == nil || s.visteRisposte[url] {
		return
	}
	if s.byteRisposte >= maxTotaleRisposte {
		return
	}
	if s.visteRisposte == nil {
		s.visteRisposte = map[string]bool{}
	}
	s.visteRisposte[url] = true
	rc := rispostaCatturata{
		URL:      url,
		Status:   r.Status,
		Tipo:     tipoMedia(r),
		Corpo:    string(r.Corpo),
		Troncata: len(r.Corpo) >= maxCorpo,
	}
	if len(r.Header) > 0 {
		rc.Header = map[string][]string(r.Header)
	}
	s.byteRisposte += len(r.Corpo)
	s.risposte = append(s.risposte, rc)
}
