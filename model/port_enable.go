package model

import "gorm.io/gorm"

type PortEnable struct {
	gorm.Model
	Port      int      `gorm:"not null"` // Numero di porta
	HostID    uint     // Chiave esterna che fa riferimento a Host
	Service   *Service `gorm:"foreignKey:ServiceID"` // Relazione molti a uno con Service
	ServiceID *uint    // Chiave esterna che fa riferimento a Service
}
