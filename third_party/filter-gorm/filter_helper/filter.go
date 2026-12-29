// Package filter_helper provides a small, reflection based helper that builds
// GORM queries dynamically starting from a "filter" struct. Each field of the
// filter struct is annotated with struct tags that describe how the value must
// be applied to the query (LIKE, exact match, range, IN, sorting, ...).
//
// See the repository README for a full description of the supported tags.
package filter_helper

import (
	"sync"

	"gorm.io/gorm"
	"gorm.io/gorm/schema"
)

// FilterService builds GORM queries from filter structs using reflection.
type FilterService struct {
	db          *gorm.DB
	defaultSize int
	maxSize     int
}

// Option customizes a FilterService.
type Option func(*FilterService)

// WithDefaultSize sets the page size used when a filter does not provide one
// (or provides a non-positive value). Defaults to 10.
func WithDefaultSize(size int) Option {
	return func(f *FilterService) {
		if size > 0 {
			f.defaultSize = size
		}
	}
}

// WithMaxSize caps the page size a client can request. A value <= 0 disables the
// cap. Defaults to 100.
func WithMaxSize(size int) Option {
	return func(f *FilterService) { f.maxSize = size }
}

// schemaStore caches parsed GORM schemas across FilterService instances.
var schemaStore sync.Map

// parseSchema parses (and caches) the GORM schema of the given model so that
// relations, table names and foreign keys are resolved exactly the way GORM
// resolves them.
func (f *FilterService) parseSchema(model interface{}) (*schema.Schema, error) {
	return schema.Parse(model, &schemaStore, f.db.NamingStrategy)
}

// NewFilterService returns a FilterService bound to the given GORM connection.
func NewFilterService(db *gorm.DB, opts ...Option) FilterService {
	f := FilterService{db: db, defaultSize: 10, maxSize: 100}
	for _, opt := range opts {
		opt(&f)
	}
	return f
}

// withDB returns a copy of the service bound to a different *gorm.DB (e.g. one
// carrying a context or a transaction), preserving the configured options.
func (f FilterService) withDB(db *gorm.DB) FilterService {
	f.db = db
	return f
}
