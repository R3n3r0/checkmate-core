package engagementstore

import (
	"fmt"

	"go-va-continous-scanner/model"
	"go-va-continous-scanner/services/accesso"
	"go-va-continous-scanner/services/policy"
)

// Ingaggio ritorna l'ingaggio attivo id proiettato in policy.Ingaggio, dalla
// memoria. id 0 è "nessun ingaggio" e ritorna (nil, nil): un run non legato si
// decide identico a prima. Altrimenti è FAIL-CLOSED: se la cache non si carica
// o l'ingaggio non è attivo (o è malformato), ritorna un errore, e il flow non
// fa partire l'azione offensiva. Se la cache non si è mai caricata prova a
// caricarla (al massimo una volta al secondo).
func (s *Store) Ingaggio(id uint) (*policy.Ingaggio, error) {
	if id == 0 {
		return nil, nil
	}
	if s == nil {
		return nil, fmt.Errorf("gli ingaggi non sono collegati: fail-closed per l'ingaggio %d", id)
	}
	c := s.stato.Load()
	if c == nil {
		s.mu.Lock()
		if s.stato.Load() == nil && s.now().Sub(s.tentativo) >= riprovaOgni {
			_ = s.caricaLocked("decisione")
		}
		s.mu.Unlock()
		if c = s.stato.Load(); c == nil {
			return nil, fmt.Errorf("gli ingaggi non si leggono dal DB (fail-closed): un'azione offensiva legata all'ingaggio %d non parte", id)
		}
	}
	ig, ok := c.ingaggi[id]
	if !ok {
		return nil, fmt.Errorf("l'ingaggio %d non è attivo o non esiste (fail-closed)", id)
	}
	return ig, nil
}

// PerLancio risolve l'ingaggio id al momento in cui un run vi si lega
// (controller.lancioLegato, POST /api/workflows/:id/run con ingaggio_id) e
// ritorna la Versione da mettere nel lancio (Lancio.IngaggioVersione), con cui
// poi lo stadio dell'ingaggio di policy.Decidi impone il perimetro. È il punto
// in cui l'ingaggio diventa raggiungibile da un lancio: senza, nessun run
// avrebbe mai IngaggioID != 0 (docs/DESIGN-AUDIT-PRODOTTO.md §1.6).
//
//   - id 0 è "nessun ingaggio": (0, nil), il comportamento storico.
//   - fail-closed come Ingaggio: se la cache non si carica o l'ingaggio non è
//     attivo (o è malformato) ritorna un errore, e il run non parte legato.
//   - visibilità: l'ingaggio dev'essere nel perimetro di chi lancia
//     (acc.Vede il suo team), così non si lega un run all'ingaggio di un
//     altro team per girare sui suoi bersagli autorizzati.
//
// La Versione viene dalla cache (la stessa che decide la policy), non dal DB:
// un ingaggio cambiato dopo il lancio invaliderà l'approvazione del nodo (§2.4).
func (s *Store) PerLancio(id uint, acc accesso.Accesso) (uint, error) {
	if id == 0 {
		return 0, nil
	}
	ig, err := s.Ingaggio(id)
	if err != nil {
		return 0, err
	}
	team, err := s.teamDi(id)
	if err != nil {
		return 0, err
	}
	if !acc.Tutto && !acc.Vede(team) {
		return 0, fmt.Errorf("l'ingaggio %d non è nel perimetro di chi lancia: il run non vi si lega", id)
	}
	return ig.Versione, nil
}

// teamDi legge il solo team dell'ingaggio id dal DB (per il controllo di
// visibilità di PerLancio: la cache tiene la policy.Ingaggio, che non porta il
// team). Errore se l'ingaggio non c'è più: fail-closed, il run non vi si lega.
func (s *Store) teamDi(id uint) (string, error) {
	if s == nil {
		return "", fmt.Errorf("gli ingaggi non sono collegati: fail-closed per l'ingaggio %d", id)
	}
	var righe []model.Engagement
	if err := s.db.Where("id = ?", id).Limit(1).Select("team").Find(&righe).Error; err != nil {
		return "", err
	}
	if len(righe) == 0 {
		return "", fmt.Errorf("l'ingaggio %d non esiste (fail-closed)", id)
	}
	return righe[0].Team, nil
}
