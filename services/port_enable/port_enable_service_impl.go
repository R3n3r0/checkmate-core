package port_enable

import (
	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/model/filters"
	"go-va-continous-scanner/repository"
)

type PortEnableServiceImpl struct {
	repo repository.PortEnableRepositoryInterface
}

// NewPortEnableServiceImpl NewPortEnableService crea un nuovo PortEnableService
func NewPortEnableServiceImpl(repo repository.PortEnableRepositoryInterface) PortEnableService {
	return &PortEnableServiceImpl{repo}
}

// AddPortEnable aggiunge un nuovo PortEnable nel repository e restituisce un DTO
func (s *PortEnableServiceImpl) AddPortEnable(PortEnableRequest *dto.PortEnableRequestDTO) (*dto.PortEnableResponseDTO, error) {
	PortEnable := model.PortEnable{Port: PortEnableRequest.Port, HostID: PortEnableRequest.HostId,
		ServiceID: PortEnableRequest.ServiceId}

	if err := s.repo.AddPortEnable(&PortEnable); err != nil {
		return nil, err
	}

	return &dto.PortEnableResponseDTO{
		ID:        PortEnable.ID,
		Port:      PortEnable.Port,
		HostId:    PortEnable.HostID,
		ServiceId: PortEnable.ServiceID,
		CreatedAt: PortEnable.CreatedAt,
		UpdatedAt: PortEnable.UpdatedAt,
	}, nil
}

// GetPortEnables recupera gli PortEnable applicando i filtri e restituisce un array di DTO
func (s *PortEnableServiceImpl) GetPortEnables(filter filters.PortEnableFilter) ([]dto.PortEnableResponseDTO, error) {
	PortEnables, err := s.repo.GetPortEnables(filter)
	if err != nil {
		return nil, err
	}

	PortEnableDTOs := []dto.PortEnableResponseDTO{}
	for _, PortEnable := range PortEnables {
		PortEnableDTOs = append(PortEnableDTOs, dto.PortEnableResponseDTO{
			ID:        PortEnable.ID,
			Port:      PortEnable.Port,
			HostId:    PortEnable.HostID,
			ServiceId: PortEnable.ServiceID,
			CreatedAt: PortEnable.CreatedAt,
			UpdatedAt: PortEnable.UpdatedAt,
		})
	}
	return PortEnableDTOs, nil
}

// GetPortEnableByID recupera un PortEnable per ID e restituisce un DTO
func (s *PortEnableServiceImpl) GetPortEnableByID(id uint) (*dto.PortEnableResponseDTO, error) {
	PortEnable, err := s.repo.GetPortEnableByID(id)
	if err != nil {
		return nil, err
	}

	return &dto.PortEnableResponseDTO{
		ID:        PortEnable.ID,
		Port:      PortEnable.Port,
		HostId:    PortEnable.HostID,
		ServiceId: PortEnable.ServiceID,
		CreatedAt: PortEnable.CreatedAt,
		UpdatedAt: PortEnable.UpdatedAt,
	}, nil
}

// UpdatePortEnable aggiorna un PortEnable esistente
func (s *PortEnableServiceImpl) UpdatePortEnable(id uint, PortEnableRequest *dto.PortEnableRequestUpdateDTO) error {
	PortEnable := model.PortEnable{
		Port:      PortEnableRequest.Port,
		HostID:    PortEnableRequest.HostId,
		ServiceID: PortEnableRequest.ServiceId,
	}

	return s.repo.UpdatePortEnable(id, &PortEnable)
}

// DeletePortEnable elimina un PortEnable per ID
func (s *PortEnableServiceImpl) DeletePortEnable(id uint) error {
	return s.repo.DeletePortEnable(id)
}
