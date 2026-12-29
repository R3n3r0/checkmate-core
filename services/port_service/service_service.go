package port_service

import (
	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/model/filters"
)

type ServiceService interface {
	AddService(Service *dto.ServiceRequestDTO) (*dto.ServiceResponseDTO, error)
	GetServices(filter filters.ServiceFilter) ([]dto.ServiceResponseDTO, error)
	GetServiceByID(id uint) (*dto.ServiceResponseDTO, error)
	UpdateService(id uint, Service *dto.ServiceRequestUpdateDTO) error
	DeleteService(id uint) error
}
