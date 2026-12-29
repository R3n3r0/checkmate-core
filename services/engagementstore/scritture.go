package engagementstore

import (
	"fmt"

	"go-va-continous-scanner/model"
	"go-va-continous-scanner/services/accesso"

	"gorm.io/gorm"
)

// Crea valida e salva un ingaggio nuovo, in bozza (draft): non decide nulla
// finché un'altra persona non lo approva (Approva). Versione parte da 1.
func (s *Store) Crea(req Richiesta, actor string) (Vista, error) {
	e, err := valida(req)
	if err != nil {
		return Vista{}, err
	}
	e.Stato = model.EngagementDraft
	e.Versione = 1
	e.CreatoDa = clip(actor, 320)
	now := s.now().UTC()
	e.CreatedAt, e.UpdatedAt = now, now
	err = s.db.Transaction(func(tx *gorm.DB) error {
		var n int64
		if err := tx.Model(&model.Engagement{}).Count(&n).Error; err != nil {
			return err
		}
		if n >= MaxIngaggi {
			return fmt.Errorf("%w: ci sono già %d ingaggi, chiudine qualcuno", ErrNonValido, MaxIngaggi)
		}
		if err := tx.Create(&e).Error; err != nil {
			return err
		}
		// Un draft non decide, ma la versione cambia comunque: tiene coerente
		// il contatore fra istanze senza casi speciali.
		return s.nuovaVersione(tx, actor)
	})
	if err != nil {
		return Vista{}, err
	}
	s.ricarica()
	return VistaDi(e), nil
}

// Aggiorna sostituisce i campi dell'ingaggio id e ne incrementa la Versione:
// un ingaggio modificato dopo un'approvazione del nodo la invalida
// (improntaPolicy include la versione, §2.4). Un ingaggio chiuso non si tocca.
// false se non c'è.
func (s *Store) Aggiorna(id uint, req Richiesta, actor string) (Vista, bool, error) {
	nuova, err := valida(req)
	if err != nil {
		return Vista{}, false, err
	}
	var out model.Engagement
	trovata := false
	err = s.db.Transaction(func(tx *gorm.DB) error {
		var righe []model.Engagement
		if err := tx.Where("id = ?", id).Limit(1).Find(&righe).Error; err != nil {
			return err
		}
		if len(righe) == 0 {
			return nil
		}
		trovata = true
		vecchia := righe[0]
		if vecchia.Stato == model.EngagementChiuso {
			return fmt.Errorf("%w: un ingaggio chiuso non si modifica", ErrTransizione)
		}
		nuova.ID = vecchia.ID
		nuova.Stato = vecchia.Stato
		nuova.CreatoDa, nuova.CreatedAt = vecchia.CreatoDa, vecchia.CreatedAt
		nuova.ApprovatoDa, nuova.ApprovatoIl = vecchia.ApprovatoDa, vecchia.ApprovatoIl
		nuova.Versione = vecchia.Versione + 1
		nuova.UpdatedAt = s.now().UTC()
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

// Approva porta l'ingaggio id da draft ad attivo: da qui i run legati si
// decidono dentro il suo perimetro. Chi l'ha creato NON può approvarlo
// (ErrAutoApprovazione, §2.4): serve un'altra persona. false se non c'è.
func (s *Store) Approva(id uint, approvatore string) (Vista, bool, error) {
	ap := clip(approvatore, 320)
	var out model.Engagement
	trovata := false
	err := s.db.Transaction(func(tx *gorm.DB) error {
		var righe []model.Engagement
		if err := tx.Where("id = ?", id).Limit(1).Find(&righe).Error; err != nil {
			return err
		}
		if len(righe) == 0 {
			return nil
		}
		trovata = true
		e := righe[0]
		if e.Stato != model.EngagementDraft {
			return fmt.Errorf("%w: si approva solo un ingaggio in bozza (è %q)", ErrTransizione, e.Stato)
		}
		if ap == "" || e.CreatoDa == ap {
			return ErrAutoApprovazione
		}
		now := s.now().UTC()
		e.Stato = model.EngagementAttivo
		e.ApprovatoDa, e.ApprovatoIl = ap, &now
		e.UpdatedAt = now
		if err := tx.Save(&e).Error; err != nil {
			return err
		}
		out = e
		return s.nuovaVersione(tx, approvatore)
	})
	if err != nil || !trovata {
		return Vista{}, trovata, err
	}
	s.ricarica()
	return VistaDi(out), true, nil
}

// CambiaStato sospende o chiude un ingaggio attivo, o riattiva un sospeso. Non
// porta un draft ad attivo (lo fa Approva, con il controllo di chi approva) né
// tocca un chiuso (definitivo). false se non c'è.
func (s *Store) CambiaStato(id uint, nuovo model.EngagementStatus, actor string) (Vista, bool, error) {
	if nuovo != model.EngagementAttivo && nuovo != model.EngagementSospeso && nuovo != model.EngagementChiuso {
		return Vista{}, false, fmt.Errorf("%w: stato %q sconosciuto", ErrNonValido, nuovo)
	}
	var out model.Engagement
	trovata := false
	err := s.db.Transaction(func(tx *gorm.DB) error {
		var righe []model.Engagement
		if err := tx.Where("id = ?", id).Limit(1).Find(&righe).Error; err != nil {
			return err
		}
		if len(righe) == 0 {
			return nil
		}
		trovata = true
		e := righe[0]
		if !transizioneAmmessa(e.Stato, nuovo) {
			return fmt.Errorf("%w: da %q a %q", ErrTransizione, e.Stato, nuovo)
		}
		e.Stato = nuovo
		e.UpdatedAt = s.now().UTC()
		if err := tx.Save(&e).Error; err != nil {
			return err
		}
		out = e
		return s.nuovaVersione(tx, actor)
	})
	if err != nil || !trovata {
		return Vista{}, trovata, err
	}
	s.ricarica()
	return VistaDi(out), true, nil
}

// transizioneAmmessa dice se il cambio di stato è ammesso per CambiaStato (le
// transizioni verso attivo da draft passano solo da Approva).
func transizioneAmmessa(da, a model.EngagementStatus) bool {
	switch da {
	case model.EngagementAttivo:
		return a == model.EngagementSospeso || a == model.EngagementChiuso
	case model.EngagementSospeso:
		return a == model.EngagementAttivo || a == model.EngagementChiuso
	default:
		return false
	}
}

// Lista ritorna gli ingaggi che il perimetro acc vede, in ordine di ID. Legge
// il DB, non la memoria: la console vede anche i draft e i chiusi.
func (s *Store) Lista(acc accesso.Accesso) ([]Vista, error) {
	q := s.db.Order("id")
	if !acc.Tutto {
		q = q.Where("team IN ?", acc.Visibili())
	}
	var righe []model.Engagement
	if err := q.Find(&righe).Error; err != nil {
		return nil, err
	}
	out := make([]Vista, 0, len(righe))
	for _, r := range righe {
		out = append(out, VistaDi(r))
	}
	return out, nil
}
