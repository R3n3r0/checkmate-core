package port_service

import (
	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/model/filters"
	"go-va-continous-scanner/repository"
)

type ServiceServiceImpl struct {
	repo repository.ServiceRepositoryInterface
}

// NewServiceServiceImpl NewServiceService crea un nuovo ServiceService
func NewServiceServiceImpl(repo repository.ServiceRepositoryInterface) ServiceService {
	return &ServiceServiceImpl{repo}
}

// AddService aggiunge un nuovo Service nel repository e restituisce un DTO
func (s *ServiceServiceImpl) AddService(ServiceRequest *dto.ServiceRequestDTO) (*dto.ServiceResponseDTO, error) {
	Service := model.Service{Name: ServiceRequest.Name, Regex: ServiceRequest.Regex}

	if err := s.repo.AddService(&Service); err != nil {
		return nil, err
	}

	return &dto.ServiceResponseDTO{
		ID:        Service.ID,
		Name:      Service.Name,
		Regex:     Service.Regex,
		CreatedAt: Service.CreatedAt,
		UpdatedAt: Service.UpdatedAt,
	}, nil
}

// GetServices recupera gli Service applicando i filtri e restituisce un array di DTO
func (s *ServiceServiceImpl) GetServices(filter filters.ServiceFilter) ([]dto.ServiceResponseDTO, error) {
	Services, err := s.repo.GetServices(filter)
	if err != nil {
		return nil, err
	}

	ServiceDTOs := []dto.ServiceResponseDTO{}
	for _, Service := range Services {
		ServiceDTOs = append(ServiceDTOs, dto.ServiceResponseDTO{
			ID:        Service.ID,
			Name:      Service.Name,
			Regex:     Service.Regex,
			CreatedAt: Service.CreatedAt,
			UpdatedAt: Service.UpdatedAt,
		})
	}
	return ServiceDTOs, nil
}

// GetServiceByID recupera un Service per ID e restituisce un DTO
func (s *ServiceServiceImpl) GetServiceByID(id uint) (*dto.ServiceResponseDTO, error) {
	Service, err := s.repo.GetServiceByID(id)
	if err != nil {
		return nil, err
	}

	return &dto.ServiceResponseDTO{
		ID:        Service.ID,
		Name:      Service.Name,
		Regex:     Service.Regex,
		CreatedAt: Service.CreatedAt,
		UpdatedAt: Service.UpdatedAt,
	}, nil
}

// UpdateService aggiorna un Service esistente
func (s *ServiceServiceImpl) UpdateService(id uint, ServiceRequest *dto.ServiceRequestUpdateDTO) error {
	Service := model.Service{
		Name:  ServiceRequest.Name,
		Regex: ServiceRequest.Regex,
	}

	return s.repo.UpdateService(id, &Service)
}

// DeleteService elimina un Service per ID
func (s *ServiceServiceImpl) DeleteService(id uint) error {
	return s.repo.DeleteService(id)
}
