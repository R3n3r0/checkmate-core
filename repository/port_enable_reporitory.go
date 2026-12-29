package repository

import (
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/model/filters"
)

type PortEnableRepositoryInterface interface {
	GetPortEnables(filter filters.PortEnableFilter) ([]model.PortEnable, error)
	AddPortEnable(PortEnable *model.PortEnable) error
	GetPortEnableByID(id uint) (*model.PortEnable, error)
	UpdatePortEnable(id uint, PortEnable *model.PortEnable) error
	DeletePortEnable(id uint) error
}
