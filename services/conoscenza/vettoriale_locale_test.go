package conoscenza

import (
	"context"
	"path/filepath"
	"testing"

	"go-va-continous-scanner/model"

	"github.com/stretchr/testify/require"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	gormlogger "gorm.io/gorm/logger"
)

// embedderFinto è un Embedder puro e deterministico per i test: associa a ogni
// testo un vettore noto, senza rete. Il testo "assente" prende un vettore
// ortogonale così la similarità è prevedibile.
type embedderFinto struct {
	versione string
	vettori  map[string][]float32
}

func (e *embedderFinto) Versione() string { return e.versione }

func (e *embedderFinto) Embedding(_ context.Context, testi []string) ([][]float32, error) {
	out := make([][]float32, len(testi))
	for i, t := range testi {
		if v, ok := e.vettori[t]; ok {
			out[i] = v
			continue
		}
		out[i] = []float32{0, 0, 1}
	}
	return out, nil
}

func nuovoDB(t *testing.T) *gorm.DB {
	t.Helper()
	db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "con.db")), &gorm.Config{Logger: gormlogger.Discard})
	require.NoError(t, err)
	require.NoError(t, db.AutoMigrate(&model.VettoreDoc{}))
	return db
}
