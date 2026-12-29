package policystore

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

// caricaLocked legge versione e regole e le mette in memoria; con s.mu
// preso. La versione si legge prima delle regole: una scrittura che arriva
// fra le due letture lascia in memoria regole più nuove della versione, e
// il controllo successivo le ricarica, mai il contrario.
func (s *Store) caricaLocked(perche string) error {
	// Il tentativo si segna alla fine: chi aspettava il mutex durante una
	// query lenta trova un tentativo recente e non ne rifà un'altra, invece
	// di mettersi in fila con la stessa attesa.
	defer func() { s.tentativo = s.now() }()
	versione, err := s.versione(s.db)
	var righe []model.PolicyRule
	var modi []model.PolicyTargetMode
	if err == nil {
		err = s.db.Where("enabled = ?", true).Order("id").Find(&righe).Error
	}
	if err == nil {
		err = s.db.Order("team").Find(&modi).Error
	}
	if err != nil {
		s.segnalaErrore(err, perche)
		return err
	}
	regole := make([]policy.Regola, 0, len(righe))
	for _, r := range righe {
		regole = append(regole, regolaDi(r))
	}
	s.stato.Store(&cache{regole: policy.Nuovo(regole...).ConModalita(modalitaDi(modi, s.applica)), versione: versione})
	if s.inErrore {
		s.inErrore = false
		logger.LogInfo(fmt.Sprintf("policy: regole del DB caricate di nuovo (%d abilitate)", len(regole)))
	}
	return nil
}

// segnalaErrore logga un caricamento fallito: ogni volta all'avvio e la
// prima volta di una serie dopo, per non riempire il log ogni Intervallo.
func (s *Store) segnalaErrore(err error, perche string) {
	if s.stato.Load() == nil {
		if !s.inErrore || perche == "avvio" {
			logger.LogErrorWithLine(err, "ATTENZIONE policy: le regole del DB non si caricano ("+perche+"): finché il DB non risponde valgono solo quelle delle variabili d'ambiente, e i bersagli dei nodi net:private si registrano senza controllarli")
		}
	} else if !s.inErrore {
		logger.LogErrorWithLine(err, "policy: ricaricamento delle regole del DB fallito: si tengono le ultime caricate")
	}
	s.inErrore = true
}

// versione legge la riga di versione; "" se non c'è (nessuna scrittura
// ancora).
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

// Controlla ricarica le regole se un'altra istanza le ha cambiate (o se non
// si sono mai caricate). La chiama Avvia ogni Intervallo.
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

// ricarica rilegge le regole dopo una scrittura di questa istanza. Se non
// ci riesce restano le vecchie con la vecchia versione, e il controllo
// periodico le ricarica.
func (s *Store) ricarica() {
	s.mu.Lock()
	defer s.mu.Unlock()
	_ = s.caricaLocked("dopo una scrittura")
}

// nuovaVersione scrive una versione nuova nella transazione della
// scrittura.
func (s *Store) nuovaVersione(tx *gorm.DB, actor string) error {
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		return err
	}
	return tx.Save(&model.Setting{Name: Versione, Value: hex.EncodeToString(b), UpdatedBy: clip(actor, 320), UpdatedAt: s.now().UTC()}).Error
}
