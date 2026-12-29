package repository

import (
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/model/filters"
)

type ServiceRepositoryInterface interface {
	GetServices(filter filters.ServiceFilter) ([]model.Service, error)
	AddService(Service *model.Service) error
	GetServiceByID(id uint) (*model.Service, error)
	UpdateService(id uint, Service *model.Service) error
	DeleteService(id uint) error
}
