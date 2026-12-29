// Package db_helper è un adattatore sottile sopra la libreria
// github.com/R3n3r0/filter-gorm (package filter_helper).
//
// In precedenza qui c'era un filtro reflection scritto a mano che concatenava
// direttamente sortBy/sortOrder nella clausola ORDER BY: una SQL injection.
// La libreria risolve il problema alla radice — la direzione di ordinamento è
// in whitelist e la colonna di sort è validata contro lo schema GORM, quindi
// SortBy/SortOrder non possono più iniettare SQL — e supporta gli stessi tag
// (inclusi gli alias numerici "1".."12") già usati dalle struct in model/filters,
// per cui nulla a valle deve cambiare.
package db_helper

import (
	"github.com/R3n3r0/filter-gorm/filter_helper"
	"gorm.io/gorm"
)

// FilterService è un alias di tipo verso l'implementazione della libreria: i
// call site esistenti (repository, startup, test) continuano a usare
// db_helper.FilterService senza modifiche.
type FilterService = filter_helper.FilterService

// NewFilterService costruisce il servizio di filtro dalla connessione GORM.
func NewFilterService(db *gorm.DB) FilterService {
	return filter_helper.NewFilterService(db)
}
