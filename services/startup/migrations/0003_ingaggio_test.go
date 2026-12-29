package migrations

import (
	"testing"

	"github.com/stretchr/testify/require"
	"go-va-continous-scanner/model"
)

// TestIngaggio0003DBVuoto: su un DB vuoto Esegui crea la tabella engagements e
// registra 0003.
func TestIngaggio0003DBVuoto(t *testing.T) {
	db := nuovoDB(t)
	require.NoError(t, Esegui(db))
	require.True(t, db.Migrator().HasTable(&model.Engagement{}))

	var r model.SchemaMigration
	require.NoError(t, db.First(&r, "id = ?", "0003_ingaggio").Error)
	require.Equal(t, somma(ingaggio0003), r.Checksum)
}

// TestIngaggio0003Idempotente: il Su di 0003 è idempotente, sia su un DB dove
// la tabella non c'è ancora (la crea) sia su uno dove c'è già con dei dati (non
// li tocca e non fallisce).
func TestIngaggio0003Idempotente(t *testing.T) {
	// DB senza la tabella: Su la crea.
	db := nuovoDB(t)
	require.False(t, db.Migrator().HasTable(&model.Engagement{}))
	require.NoError(t, ingaggio0003.Su(db))
	require.True(t, db.Migrator().HasTable(&model.Engagement{}))

	// Una riga preesistente.
	e := model.Engagement{Team: "rosso", Nome: "x", Targets: "app.example.com", Livello: "passivo", Stato: model.EngagementAttivo, Versione: 1}
	require.NoError(t, db.Create(&e).Error)

	// Riapplicare Su non tocca i dati né fallisce (AutoMigrate guardato).
	require.NoError(t, ingaggio0003.Su(db))
	var n int64
	require.NoError(t, db.Model(&model.Engagement{}).Count(&n).Error)
	require.Equal(t, int64(1), n)
	var ric model.Engagement
	require.NoError(t, db.First(&ric, e.ID).Error)
	require.Equal(t, "app.example.com", ric.Targets)
}

// TestIngaggio0003ForwardOnly: 0003 è forward-only (Giu nil), Rollback lo dice.
func TestIngaggio0003ForwardOnly(t *testing.T) {
	require.Nil(t, ingaggio0003.Giu)
	db := nuovoDB(t)
	require.NoError(t, Esegui(db))
	err := Rollback(db, "0003_ingaggio")
	require.Error(t, err)
	require.Contains(t, err.Error(), "forward-only")
}
