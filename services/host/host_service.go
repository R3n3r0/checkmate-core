package host

import (
	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/model/filters"
)

type HostService interface {
	AddHost(host *dto.HostRequestDTO) (*dto.HostResponseDTO, error)
	GetHosts(filter filters.HostFilter) ([]dto.HostResponseDTO, error)
	GetHostByID(id uint) (*dto.HostResponseDTO, error)
	UpdateHost(id uint, host *dto.HostRequestUpdateDTO) error
	DeleteHost(id uint) error
}
