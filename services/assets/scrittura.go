package assets

import (
	"errors"

	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/model"
	"gorm.io/gorm"
)

// hostTaken dice se un asset diverso da id ha già quell'host.
func hostTaken(tx *gorm.DB, host string, id uint) (bool, error) {
	var n int64
	err := tx.Model(&model.AssetMeta{}).Where("host = ? AND id <> ?", host, id).Count(&n).Error
	return n > 0, err
}

// Create salva i metadati di un host che non ne ha. actor finisce in
// UpdatedBy.
func (s *Store) Create(req dto.AssetRequest, actor string) (dto.AssetDTO, error) {
	m, err := Validate(req)
	if err != nil {
		return dto.AssetDTO{}, err
	}
	m.UpdatedBy = clip(actor, 300)
	if m.Status == "" {
		m.Status = model.AssetConfirmed
	}
	if req.Team != nil {
		m.Team = *req.Team
	}
	err = s.db.Transaction(func(tx *gorm.DB) error {
		taken, err := hostTaken(tx, m.Host, 0)
		if err != nil {
			return err
		}
		if taken {
			return ErrDuplicate
		}
		return tx.Create(&m).Error
	})
	if err != nil {
		// Due richieste insieme passano entrambe il controllo: la seconda
		// si ferma sul vincolo di unicità, che va riportato come doppione.
		if !errors.Is(err, ErrDuplicate) {
			if taken, terr := hostTaken(s.db, m.Host, 0); terr == nil && taken {
				err = ErrDuplicate
			}
		}
		return dto.AssetDTO{}, err
	}
	return s.one(&m)
}

// Update sostituisce i metadati di un asset (tutti i campi: quelli omessi
// diventano vuoti). L'host si può cambiare, se il nuovo non ha già i suoi.
func (s *Store) Update(id uint, req dto.AssetRequest, actor string) (dto.AssetDTO, error) {
	in, err := Validate(req)
	if err != nil {
		return dto.AssetDTO{}, err
	}
	var out *model.AssetMeta
	err = s.db.Transaction(func(tx *gorm.DB) error {
		m, err := s.load(tx, id)
		if err != nil {
			return err
		}
		taken, err := hostTaken(tx, in.Host, id)
		if err != nil {
			return err
		}
		if taken {
			return ErrDuplicate
		}
		m.Host, m.Owner, m.Tags, m.Notes = in.Host, in.Owner, in.Tags, in.Notes
		m.Criticality, m.CriticalityRank = in.Criticality, in.CriticalityRank
		if in.Status != "" {
			m.Status = in.Status
		}
		if req.Team != nil {
			m.Team = *req.Team
		}
		m.UpdatedBy = clip(actor, 300)
		out = m
		// Save scrive anche i campi vuoti (un tag tolto, la criticità
		// azzerata), che Updates con una struct salterebbe.
		return tx.Save(m).Error
	})
	if err != nil {
		if !errors.Is(err, ErrDuplicate) && !errors.Is(err, ErrNotFound) {
			if taken, terr := hostTaken(s.db, in.Host, id); terr == nil && taken {
				err = ErrDuplicate
			}
		}
		return dto.AssetDTO{}, err
	}
	return s.one(out)
}

// Delete cancella i metadati di un asset. I finding dell'host restano: ne
// perdono solo proprietario, tag e criticità.
func (s *Store) Delete(id uint) error {
	res := s.db.Delete(&model.AssetMeta{}, id)
	if res.Error != nil {
		return res.Error
	}
	if res.RowsAffected == 0 {
		return ErrNotFound
	}
	return nil
}
