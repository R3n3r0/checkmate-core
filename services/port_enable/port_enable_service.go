package port_enable

import (
	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/model/filters"
)

type PortEnableService interface {
	AddPortEnable(portEnable *dto.PortEnableRequestDTO) (*dto.PortEnableResponseDTO, error)
	GetPortEnables(filter filters.PortEnableFilter) ([]dto.PortEnableResponseDTO, error)
	GetPortEnableByID(id uint) (*dto.PortEnableResponseDTO, error)
	UpdatePortEnable(id uint, portEnable *dto.PortEnableRequestUpdateDTO) error
	DeletePortEnable(id uint) error
}
