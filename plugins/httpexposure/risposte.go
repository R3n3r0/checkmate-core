package main

import "go-va-continous-scanner/plugins/httpresp"

// maxTotaleRisposte e' il tetto ai byte di corpo catturati per la porta
// responses: oltre questo non si cattura piu'. Il catalogo e' limitato e ogni
// corpo e' gia' tagliato a maxCorpo, quindi in pratica non si raggiunge; e' una
// difesa contro payload fuori scala verso il nodo a valle.
const maxTotaleRisposte = 24 << 20

// rispostaCatturata e' il payload della porta responses, condiviso in
// plugins/httpresp: cosi' detect lo consuma allo stesso modo di web-crawl.
type rispostaCatturata = httpresp.Risposta

// catturaRisposta conserva la risposta di un controllo per la porta responses,
// se e' accesa e c'e' ancora budget. Il corpo e' gia' limitato a maxCorpo dal
// fetch; qui si marca solo se risultava troncato e si tiene il totale sotto il
// tetto.
func (s *scanner) catturaRisposta(url string, r *Risposta) {
	if !s.emettiRisposte || r == nil {
		return
	}
	if s.byteRisposte >= maxTotaleRisposte {
		return
	}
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
