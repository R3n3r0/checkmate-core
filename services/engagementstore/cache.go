package engagementstore

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"sync"
	"time"

	"go-va-continous-scanner/logger"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/services/policy"

	"gorm.io/gorm"
)

// Carica legge gli ingaggi attivi dal DB, all'avvio. Un errore si logga e si
// ritorna: la cache manca finché un caricamento non riesce (e Ingaggio è
// fail-closed finché manca).
func (s *Store) Carica() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.caricaLocked("avvio")
}

// caricaLocked legge versione e ingaggi attivi e li mette in memoria; con s.mu
// preso. La versione si legge prima degli ingaggi: una scrittura fra le due
// letture lascia in memoria ingaggi più nuovi della versione, e il controllo
// successivo li ricarica, mai il contrario.
func (s *Store) caricaLocked(perche string) error {
	defer func() { s.tentativo = s.now() }()
	versione, err := s.versione(s.db)
	var righe []model.Engagement
	if err == nil {
		err = s.db.Where("stato = ?", model.EngagementAttivo).Order("id").Find(&righe).Error
	}
	if err != nil {
		s.segnalaErrore(err, perche)
		return err
	}
	ingaggi := make(map[uint]*policy.Ingaggio, len(righe))
	for _, r := range righe {
		ig, err := ingaggioDi(r)
		if err != nil {
			// Un ingaggio attivo malformato (una riga cambiata a mano) non entra
			// nella cache: resta fail-closed per i run che vi sono legati, invece
			// di decidere con un perimetro mezzo letto.
			logger.LogErrorWithLine(err, fmt.Sprintf("ATTENZIONE ingaggi: l'ingaggio %d (%q) è attivo ma malformato: i run legati non partiranno finché non lo si corregge", r.ID, r.Nome))
			continue
		}
		ingaggi[r.ID] = ig
	}
	s.stato.Store(&cache{ingaggi: ingaggi, versione: versione})
	if s.inErrore {
		s.inErrore = false
		logger.LogInfo(fmt.Sprintf("ingaggi: caricati di nuovo (%d attivi)", len(ingaggi)))
	}
	return nil
}

// segnalaErrore logga un caricamento fallito: ogni volta all'avvio e la prima
// volta di una serie dopo, per non riempire il log ogni Intervallo.
func (s *Store) segnalaErrore(err error, perche string) {
	if s.stato.Load() == nil {
		if !s.inErrore || perche == "avvio" {
			logger.LogErrorWithLine(err, "ATTENZIONE ingaggi: gli ingaggi non si caricano dal DB ("+perche+"): finché il DB non risponde ogni run legato a un ingaggio è fail-closed per l'offensivo")
		}
	} else if !s.inErrore {
		logger.LogErrorWithLine(err, "ingaggi: ricaricamento fallito: si tengono gli ultimi caricati")
	}
	s.inErrore = true
}

// versione legge la riga di versione; "" se non c'è (nessuna scrittura ancora).
func (s *Store) versione(tx *gorm.DB) (string, error) {
	var righe []model.Setting
	if err := tx.Where("name = ?", Versione).Limit(1).Find(&righe).Error; err != nil {
		return "", err
	}
	if len(righe) == 0 {
		return "", nil
	}
	return righe[0].Value, nil
}

// Controlla ricarica gli ingaggi se un'altra istanza li ha cambiati (o se non
// si sono mai caricati). La chiama Avvia ogni Intervallo.
func (s *Store) Controlla() {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.stato.Load()
	if c == nil {
		_ = s.caricaLocked("controllo periodico")
		return
	}
	v, err := s.versione(s.db)
	if err != nil {
		s.segnalaErrore(err, "controllo periodico")
		return
	}
	if v != c.versione {
		_ = s.caricaLocked("controllo periodico")
	}
}

// Avvia il controllo periodico; la funzione ritornata lo ferma.
func (s *Store) Avvia(ogni time.Duration) func() {
	stop := make(chan struct{})
	fatto := make(chan struct{})
	go func() {
		defer close(fatto)
		t := time.NewTicker(ogni)
		defer t.Stop()
		for {
			select {
			case <-stop:
				return
			case <-t.C:
				s.Controlla()
			}
		}
	}()
	var once sync.Once
	return func() {
		once.Do(func() {
			close(stop)
			<-fatto
		})
	}
}

// ricarica rilegge gli ingaggi dopo una scrittura di questa istanza.
func (s *Store) ricarica() {
	s.mu.Lock()
	defer s.mu.Unlock()
	_ = s.caricaLocked("dopo una scrittura")
}

// nuovaVersione scrive una versione nuova nella transazione della scrittura:
// una modifica o un cambio di stato cambia la versione, e un'altra istanza
// (e il controllo periodico) ricarica.
func (s *Store) nuovaVersione(tx *gorm.DB, actor string) error {
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		return err
	}
	return tx.Save(&model.Setting{Name: Versione, Value: hex.EncodeToString(b), UpdatedBy: clip(actor, 320), UpdatedAt: s.now().UTC()}).Error
}
