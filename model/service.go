package model

import "gorm.io/gorm"

type Service struct {
	gorm.Model
	Name  string `gorm:"type:varchar(100);not null"` // Nome del servizio
	Regex string `gorm:"type:varchar(100);not null"` // usato per identificare il servizio sulla porta
}
