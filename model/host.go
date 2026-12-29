package model

import "gorm.io/gorm"

type Host struct {
	gorm.Model
	IP          string       `gorm:"type:varchar(15);not null;unique"` // Tipo varchar di lunghezza 15, corrispondente a un indirizzo IP
	Alias       string       `gorm:"type:varchar(100);not null"`
	PortEnables []PortEnable `gorm:"foreignKey:HostID"` // Relazione uno a molti con PortEnable
}
