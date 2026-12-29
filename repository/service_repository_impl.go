// repository/host_repository_impl.go

package repository

import (
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/model/filters"
	"go-va-continous-scanner/services/db_helper"
	"gorm.io/gorm"
)

type ServiceRepository struct {
	db            *gorm.DB
	filterService db_helper.FilterService
}

func NewServiceRepositoryImpl(db *gorm.DB, filterService db_helper.FilterService) ServiceRepositoryInterface {
	return &ServiceRepository{db: db, filterService: filterService}
}

// GetServices applica i filtri dinamici per ottenere i record Service
func (r *ServiceRepository) GetServices(filter filters.ServiceFilter) ([]model.Service, error) {
	query := r.filterService.CreateFilter(filter, model.Service{})
	var Services []model.Service
	// Esegui la query
	err := query.Find(&Services).Error
	if err != nil {
		return nil, err
	}

	return Services, nil
}

// AddService aggiunge un nuovo Service al database
func (r *ServiceRepository) AddService(Service *model.Service) error {
	return r.db.Create(Service).Error
}

// GetServiceByID recupera un Service per ID
func (r *ServiceRepository) GetServiceByID(id uint) (*model.Service, error) {
	var Service model.Service
	if err := r.db.First(&Service, id).Error; err != nil {
		return nil, err
	}
	return &Service, nil
}

// UpdateService aggiorna un Service esistente
func (r *ServiceRepository) UpdateService(id uint, Service *model.Service) error {

	return r.db.Model(&model.Service{}).Where("id = ?", id).Updates(Service).Error
}

// DeleteService elimina un Service dal database
func (r *ServiceRepository) DeleteService(id uint) error {
	return r.db.Delete(&model.Service{}, id).Error
}
