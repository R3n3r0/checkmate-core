package repository

import (
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/model/filters"
	"go-va-continous-scanner/services/db_helper"
	"gorm.io/gorm"
)

type PortEnableRepository struct {
	db            *gorm.DB
	filterService db_helper.FilterService
}

func NewPortEnableRepositoryImpl(db *gorm.DB, filterService db_helper.FilterService) PortEnableRepositoryInterface {
	return &PortEnableRepository{db: db, filterService: filterService}
}

// GetPortEnables applica i filtri dinamici per ottenere i record PortEnable
func (r *PortEnableRepository) GetPortEnables(filter filters.PortEnableFilter) ([]model.PortEnable, error) {
	query := r.filterService.CreateFilter(filter, model.PortEnable{})
	var PortEnables []model.PortEnable
	// Esegui la query
	err := query.Find(&PortEnables).Error
	if err != nil {
		return nil, err
	}

	return PortEnables, nil
}

// AddPortEnable aggiunge un nuovo PortEnable al database
func (r *PortEnableRepository) AddPortEnable(PortEnable *model.PortEnable) error {
	return r.db.Create(PortEnable).Error
}

// GetPortEnableByID recupera un PortEnable per ID
func (r *PortEnableRepository) GetPortEnableByID(id uint) (*model.PortEnable, error) {
	var PortEnable model.PortEnable
	if err := r.db.First(&PortEnable, id).Error; err != nil {
		return nil, err
	}
	return &PortEnable, nil
}

// UpdatePortEnable aggiorna un PortEnable esistente
func (r *PortEnableRepository) UpdatePortEnable(id uint, PortEnable *model.PortEnable) error {

	return r.db.Model(&model.PortEnable{}).Where("id = ?", id).Updates(PortEnable).Error
}

// DeletePortEnable elimina un PortEnable dal database
func (r *PortEnableRepository) DeletePortEnable(id uint) error {
	return r.db.Delete(&model.PortEnable{}, id).Error
}
