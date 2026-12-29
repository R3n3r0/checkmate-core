package policystore

import (
	"fmt"

	"go-va-continous-scanner/model"
	"go-va-continous-scanner/services/policy"

	"gorm.io/gorm"
)

// Crea valida e salva una regola nuova, e ricarica le regole in memoria.
func (s *Store) Crea(req Richiesta, actor string) (Vista, error) {
	r, err := valida(req)
	if err != nil {
		return Vista{}, err
	}
	r.Enabled = req.Enabled == nil || *req.Enabled
	r.CreatedBy, r.UpdatedBy = clip(actor, 320), clip(actor, 320)
	now := s.now().UTC()
	r.CreatedAt, r.UpdatedAt = now, now
	err = s.db.Transaction(func(tx *gorm.DB) error {
		var n int64
		if err := tx.Model(&model.PolicyRule{}).Count(&n).Error; err != nil {
			return err
		}
		if n >= MaxRegole {
			return fmt.Errorf("%w: ci sono già %d regole, cancellane qualcuna", ErrNonValido, MaxRegole)
		}
		if err := tx.Create(&r).Error; err != nil {
			return err
		}
		return s.nuovaVersione(tx, actor)
	})
	if err != nil {
		return Vista{}, err
	}
	s.ricarica()
	return VistaDi(r), nil
}

// Aggiorna sostituisce la regola id con la richiesta. false se non c'è.
func (s *Store) Aggiorna(id uint, req Richiesta, actor string) (Vista, bool, error) {
	nuova, err := valida(req)
	if err != nil {
		return Vista{}, false, err
	}
	var out model.PolicyRule
	trovata := false
	err = s.db.Transaction(func(tx *gorm.DB) error {
		var righe []model.PolicyRule
		if err := tx.Where("id = ?", id).Limit(1).Find(&righe).Error; err != nil {
			return err
		}
		if len(righe) == 0 {
			return nil
		}
		trovata = true
		vecchia := righe[0]
		nuova.ID, nuova.CreatedBy, nuova.CreatedAt = vecchia.ID, vecchia.CreatedBy, vecchia.CreatedAt
		nuova.Enabled = vecchia.Enabled
		if req.Enabled != nil {
			nuova.Enabled = *req.Enabled
		}
		nuova.UpdatedBy, nuova.UpdatedAt = clip(actor, 320), s.now().UTC()
		if err := tx.Save(&nuova).Error; err != nil {
			return err
		}
		out = nuova
		return s.nuovaVersione(tx, actor)
	})
	if err != nil || !trovata {
		return Vista{}, trovata, err
	}
	s.ricarica()
	return VistaDi(out), true, nil
}

// Elimina cancella la regola id. false se non c'era.
func (s *Store) Elimina(id uint, actor string) (bool, error) {
	trovata := false
	err := s.db.Transaction(func(tx *gorm.DB) error {
		res := tx.Delete(&model.PolicyRule{}, id)
		if res.Error != nil || res.RowsAffected == 0 {
			return res.Error
		}
		trovata = true
		return s.nuovaVersione(tx, actor)
	})
	if err != nil || !trovata {
		return trovata, err
	}
	s.ricarica()
	return true, nil
}

// Lista ritorna le regole delle variabili lette con getenv, in sola
// lettura, poi quelle del DB (anche disabilitate) in ordine di ID. Legge il
// DB, non la memoria: la console vede quello che è salvato.
func (s *Store) Lista(getenv func(string) string) ([]Vista, error) {
	var righe []model.PolicyRule
	// Senza tetto: MaxRegole vale alla creazione, ma due creazioni
	// concorrenti o un ripristino possono superarlo, e una regola che nega
	// non deve sparire dalla console né dalle decisioni.
	if err := s.db.Order("id").Find(&righe).Error; err != nil {
		return nil, err
	}
	env := policy.DaAmbiente(getenv).Regole()
	out := make([]Vista, 0, len(env)+len(righe))
	for _, r := range env {
		out = append(out, vistaEnv(r))
	}
	for _, r := range righe {
		out = append(out, VistaDi(r))
	}
	return out, nil
}
