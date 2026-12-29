// Package assets gestisce i metadati degli host dei finding
// (model.AssetMeta): proprietario, tag, criticità e note. L'host è quello che
// findings.HostOf ricava dall'asset, così i metadati si uniscono ai finding
// per host senza toccarne l'identità.
package assets

import (
	"errors"
	"fmt"

	"gorm.io/gorm"
)

// Limiti dei campi e delle liste.
const (
	MaxOwnerRunes   = 200
	MaxNotesRunes   = 4000
	MaxHostLength   = 255
	DefaultPageSize = 50
	MaxPageSize     = 500
)

// chunk è quanti host si cercano per query.
const chunk = 200

var (
	// ErrInvalid segnala una richiesta non valida: il messaggio va al
	// client con 400 e non contiene dati del database.
	ErrInvalid = errors.New("asset non valido")
	// ErrDuplicate: esistono già i metadati di quell'host (409).
	ErrDuplicate = errors.New("l'host ha già i suoi metadati")
	// ErrNotFound: nessun asset con quell'ID (404).
	ErrNotFound = errors.New("asset non trovato")
)

// Store legge e scrive i metadati degli host.
type Store struct {
	db *gorm.DB
}

func NewStore(db *gorm.DB) *Store {
	return &Store{db: db}
}

func invalid(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, a...))
}
