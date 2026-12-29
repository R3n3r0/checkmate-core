// repository/host_repository_impl.go

package repository

import (
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/model/filters"
	"go-va-continous-scanner/services/db_helper"
	"gorm.io/gorm"
)

type HostRepository struct {
	db            *gorm.DB
	filterService db_helper.FilterService
}

func NewHostRepositoryImpl(db *gorm.DB, filterService db_helper.FilterService) HostRepositoryInterface {
	return &HostRepository{db: db, filterService: filterService}
}

// GetHosts applica i filtri dinamici per ottenere i record Host
func (r *HostRepository) GetHosts(filter filters.HostFilter) ([]model.Host, error) {
	query := r.filterService.CreateFilter(filter, model.Host{})
	var hosts []model.Host
	// Esegui la query
	err := query.Find(&hosts).Error
	if err != nil {
		return nil, err
	}

	return hosts, nil
}

// AddHost aggiunge un nuovo Host al database
func (r *HostRepository) AddHost(host *model.Host) error {
	return r.db.Create(host).Error
}

// GetHostByID recupera un Host per ID
func (r *HostRepository) GetHostByID(id uint) (*model.Host, error) {
	var host model.Host
	if err := r.db.First(&host, id).Error; err != nil {
		return nil, err
	}
	return &host, nil
}

// UpdateHost aggiorna un Host esistente
func (r *HostRepository) UpdateHost(id uint, host *model.Host) error {

	return r.db.Model(&model.Host{}).Where("id = ?", id).Updates(host).Error
}

// DeleteHost elimina un Host dal database
func (r *HostRepository) DeleteHost(id uint) error {
	return r.db.Delete(&model.Host{}, id).Error
}
