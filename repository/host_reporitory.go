package repository

import (
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/model/filters"
)

type HostRepositoryInterface interface {
	GetHosts(filter filters.HostFilter) ([]model.Host, error)
	AddHost(host *model.Host) error
	GetHostByID(id uint) (*model.Host, error)
	UpdateHost(id uint, host *model.Host) error
	DeleteHost(id uint) error
}
