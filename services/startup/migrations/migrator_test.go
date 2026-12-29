package migrations

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"go-va-continous-scanner/logger"
	"go-va-continous-scanner/model"
	"gorm.io/driver/sqlite"
	gormlogger "gorm.io/gorm/logger"

	"gorm.io/gorm"
)

func init() { logger.InitLogger() }

// nuovoDB apre un SQLite in TempDir, come i test del backup e di startup.
func nuovoDB(t *testing.T) *gorm.DB {
	t.Helper()
	db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "mig.db")), &gorm.Config{Logger: gormlogger.Discard})
	require.NoError(t, err)
	return db
}

// registrate torna gli ID presenti in schema_migrations.
func registrate(t *testing.T, db *gorm.DB) []model.SchemaMigration {
	t.Helper()
	var righe []model.SchemaMigration
	require.NoError(t, db.Order("id").Find(&righe).Error)
	return righe
}

// TestDBVuoto: su un DB vuoto Esegui applica tutte le migrazioni, le registra
// e crea lo schema (workflows esiste).
func TestDBVuoto(t *testing.T) {
	db := nuovoDB(t)
	require.NoError(t, Esegui(db))

	righe := registrate(t, db)
	require.Len(t, righe, len(Migrazioni))
	require.Equal(t, IDBaseline, righe[0].ID)
	require.Equal(t, somma(baseline0001), righe[0].Checksum)
	require.False(t, righe[0].AppliedAt.IsZero())
	require.True(t, db.Migrator().HasTable(&model.Workflow{}))
	require.True(t, db.Migrator().HasTable(&model.SchemaMigration{}))
}

// TestRiesecuzione: una seconda Esegui non riapplica nulla e non crea
// doppioni nel registro.
func TestRiesecuzione(t *testing.T) {
	db := nuovoDB(t)
	require.NoError(t, Esegui(db))
	prima := registrate(t, db)

	require.NoError(t, Esegui(db))
	dopo := registrate(t, db)

	require.Len(t, dopo, len(prima))
	require.Equal(t, prima[0].ID, dopo[0].ID)
	// AppliedAt non cambia: la riga non è stata riscritta.
	require.Equal(t, prima[0].AppliedAt.UnixNano(), dopo[0].AppliedAt.UnixNano())
}

// TestDBPreesistente simula un DB di una versione precedente: ha solo alcune
// tabelle (qui Workflow e AssetMeta) e nessuna riga in schema_migrations.
// Esegui NON deve limitarsi a registrare 0001: deve eseguirne il Su, così
// l'AutoMigrate crea le tabelle mancanti (upgrade) senza toccare i dati già
// presenti. È la differenza con una "adozione" che salterebbe il Su e
// lascerebbe lo schema vecchio.
func TestDBPreesistente(t *testing.T) {
	db := nuovoDB(t)
	// Schema parziale, come un DB di una versione precedente.
	require.NoError(t, db.AutoMigrate(&model.Workflow{}))
	require.NoError(t, db.AutoMigrate(&model.AssetMeta{}))
	// Un asset confermato da una persona: deve restare tale dopo la migrazione.
	asset := model.AssetMeta{
		Host:      "10.0.0.9",
		Status:    model.AssetConfirmed,
		UpdatedBy: "mario.rossi",
		UpdatedAt: time.Now(),
	}
	require.NoError(t, db.Create(&asset).Error)
	// Una tabella che la versione vecchia non aveva: non esiste ancora.
	require.False(t, db.Migrator().HasTable(&model.PolicyRule{}))

	require.NoError(t, Esegui(db))

	// 0001 registrata e il suo Su eseguito: la tabella mancante ora c'è.
	righe := registrate(t, db)
	require.Len(t, righe, len(Migrazioni))
	require.Equal(t, IDBaseline, righe[0].ID)
	require.True(t, db.Migrator().HasTable(&model.PolicyRule{}),
		"il Su della baseline deve creare le tabelle mancanti su un DB preesistente")
	// I dati preesistenti sono intatti: l'asset confermato resta confermato.
	var ricaricato model.AssetMeta
	require.NoError(t, db.First(&ricaricato, "host = ?", "10.0.0.9").Error)
	require.Equal(t, model.AssetConfirmed, ricaricato.Status)
}

// TestChecksumCambiato: una migrazione già registrata con un checksum diverso
// non blocca (si logga un avviso), ma non viene riapplicata né il registro
// riscritto.
func TestChecksumCambiato(t *testing.T) {
	db := nuovoDB(t)
	require.NoError(t, db.AutoMigrate(&model.SchemaMigration{}))
	// Registra la baseline con un checksum "vecchio" diverso da quello attuale.
	require.NoError(t, db.Create(&model.SchemaMigration{
		ID: IDBaseline, Checksum: "sommadiversa", AppliedAt: time.Now().UTC(),
	}).Error)

	require.NoError(t, Esegui(db))

	// La baseline non è stata riapplicata né il suo registro riscritto: resta
	// il checksum vecchio. Le altre migrazioni pendenti vengono applicate.
	var base model.SchemaMigration
	require.NoError(t, db.First(&base, "id = ?", IDBaseline).Error)
	require.Equal(t, "sommadiversa", base.Checksum)
	require.Len(t, registrate(t, db), len(Migrazioni))
}

// TestRollbackForwardOnly: la baseline è forward-only, Rollback lo dice;
// un ID sconosciuto è un errore.
func TestRollbackForwardOnly(t *testing.T) {
	db := nuovoDB(t)
	require.NoError(t, Esegui(db))

	err := Rollback(db, IDBaseline)
	require.Error(t, err)
	require.Contains(t, err.Error(), "forward-only")

	require.Error(t, Rollback(db, "9999_inesistente"))
}
