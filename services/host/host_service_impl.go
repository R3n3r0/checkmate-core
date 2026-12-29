package host

import (
	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/model/filters"
	"go-va-continous-scanner/repository"
)

type HostServiceImpl struct {
	repo repository.HostRepositoryInterface
}

// NewHostServiceImpl NewHostService crea un nuovo HostService
func NewHostServiceImpl(repo repository.HostRepositoryInterface) HostService {
	return &HostServiceImpl{repo}
}

// AddHost aggiunge un nuovo host nel repository e restituisce un DTO
func (s *HostServiceImpl) AddHost(hostRequest *dto.HostRequestDTO) (*dto.HostResponseDTO, error) {
	host := model.Host{
		IP:    hostRequest.IP,
		Alias: hostRequest.Alias,
	}

	if err := s.repo.AddHost(&host); err != nil {
		return nil, err
	}

	return &dto.HostResponseDTO{
		ID:        host.ID,
		IP:        host.IP,
		Alias:     host.Alias,
		CreatedAt: host.CreatedAt,
		UpdatedAt: host.UpdatedAt,
	}, nil
}

// GetHosts recupera gli host applicando i filtri e restituisce un array di DTO
func (s *HostServiceImpl) GetHosts(filter filters.HostFilter) ([]dto.HostResponseDTO, error) {
	hosts, err := s.repo.GetHosts(filter)
	if err != nil {
		return nil, err
	}

	hostDTOs := []dto.HostResponseDTO{}
	for _, host := range hosts {
		hostDTOs = append(hostDTOs, dto.HostResponseDTO{
			ID:        host.ID,
			IP:        host.IP,
			Alias:     host.Alias,
			CreatedAt: host.CreatedAt,
			UpdatedAt: host.UpdatedAt,
		})
	}
	return hostDTOs, nil
}

// GetHostByID recupera un host per ID e restituisce un DTO
func (s *HostServiceImpl) GetHostByID(id uint) (*dto.HostResponseDTO, error) {
	host, err := s.repo.GetHostByID(id)
	if err != nil {
		return nil, err
	}

	return &dto.HostResponseDTO{
		ID:        host.ID,
		IP:        host.IP,
		Alias:     host.Alias,
		CreatedAt: host.CreatedAt,
		UpdatedAt: host.UpdatedAt,
	}, nil
}

// UpdateHost aggiorna un host esistente
func (s *HostServiceImpl) UpdateHost(id uint, hostRequest *dto.HostRequestUpdateDTO) error {
	host := model.Host{
		Alias: hostRequest.Alias,
	}

	return s.repo.UpdateHost(id, &host)
}

// DeleteHost elimina un host per ID
func (s *HostServiceImpl) DeleteHost(id uint) error {
	return s.repo.DeleteHost(id)
}
