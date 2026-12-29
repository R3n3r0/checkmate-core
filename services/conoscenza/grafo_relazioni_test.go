package conoscenza

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugins/findingkit"
	"go-va-continous-scanner/services/accesso"
	"go-va-continous-scanner/services/relazioni"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	gormlogger "gorm.io/gorm/logger"
)

// nuovoDBGrafo apre un SQLite con le tabelle che servono alla lettura delle
// relazioni partizionate per team.
func nuovoDBGrafo(t *testing.T) *gorm.DB {
	t.Helper()
	db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "grafo.db")), &gorm.Config{Logger: gormlogger.Discard})
	require.NoError(t, err)
	require.NoError(t, db.AutoMigrate(&model.Relation{}, &model.Workflow{}, &model.Node{}))
	return db
}

func imp(id string) string { return findingkit.ImprontaEntita("asset", id) }

// seedRelazione inserisce una relazione valida (impronte e tipo che Valida
// accetta) per un workflow.
func seedRelazione(t *testing.T, db *gorm.DB, workflowID uint, srcID, tipo, dstID string) {
	t.Helper()
	require.NoError(t, db.Create(&model.Relation{
		WorkflowID: workflowID, NodeID: 1,
		Src: imp(srcID), Dst: imp(dstID), Type: tipo,
		SrcLabel: srcID, DstLabel: dstID, SrcKind: "asset", DstKind: "asset",
	}).Error)
}

// TestGrafoViciniEPercorsi: l'adattatore a grafo legge le relazioni e trova
// vicini e percorsi in modo deterministico, read-only su services/relazioni.
func TestGrafoViciniEPercorsi(t *testing.T) {
	db := nuovoDBGrafo(t)
	// Grafo: a -runs-on-> b -runs-on-> c, e a -exposes-> d.
	seedRelazione(t, db, 1, "a", "runs-on", "b")
	seedRelazione(t, db, 1, "b", "runs-on", "c")
	seedRelazione(t, db, 1, "a", "exposes", "d")

	g := NuovoGrafoRelazioni(relazioni.NewStore(db))
	ctx := context.Background()

	// Vicini di a: b (runs-on) e d (exposes), ordinati per impronta.
	vic, err := g.Vicini(ctx, accesso.Pieno, imp("a"), "")
	require.NoError(t, err)
	require.Len(t, vic, 2)

	// Filtrando per tipo resta solo il vicino con quel tipo.
	soloRuns, err := g.Vicini(ctx, accesso.Pieno, imp("a"), "runs-on")
	require.NoError(t, err)
	require.Len(t, soloRuns, 1)
	require.Equal(t, imp("b"), soloRuns[0].Entita)
	require.Equal(t, "runs-on", soloRuns[0].Tipo)

	// Percorso a→c: a, b, c.
	perc, err := g.Percorsi(ctx, accesso.Pieno, imp("a"), imp("c"), 0)
	require.NoError(t, err)
	require.Len(t, perc, 1)
	require.Equal(t, []string{imp("a"), imp("b"), imp("c")}, perc[0].Nodi)

	// Nessun percorso d→a (archi orientati).
	nessuno, err := g.Percorsi(ctx, accesso.Pieno, imp("d"), imp("a"), 0)
	require.NoError(t, err)
	require.Empty(t, nessuno)
}

// TestGrafoPartizionePerTeam: l'adattatore rispetta il perimetro di team di
// relazioni.LeggiPer — le relazioni di un altro team non si vedono.
func TestGrafoPartizionePerTeam(t *testing.T) {
	db := nuovoDBGrafo(t)
	require.NoError(t, db.Create(&model.Workflow{Model: gorm.Model{ID: 1}, Name: "wf-rossi", Team: "rossi"}).Error)
	require.NoError(t, db.Create(&model.Workflow{Model: gorm.Model{ID: 2}, Name: "wf-verdi", Team: "verdi"}).Error)
	seedRelazione(t, db, 1, "a", "runs-on", "b") // team rossi
	seedRelazione(t, db, 2, "x", "runs-on", "y") // team verdi

	g := NuovoGrafoRelazioni(relazioni.NewStore(db))
	ctx := context.Background()
	soloRossi := accesso.PerTeam([]string{"rossi"})

	// rossi vede il proprio arco.
	vic, err := g.Vicini(ctx, soloRossi, imp("a"), "")
	require.NoError(t, err)
	require.Len(t, vic, 1)
	require.Equal(t, imp("b"), vic[0].Entita)

	// rossi non vede l'arco di verdi.
	altrui, err := g.Vicini(ctx, soloRossi, imp("x"), "")
	require.NoError(t, err)
	require.Empty(t, altrui)
}
