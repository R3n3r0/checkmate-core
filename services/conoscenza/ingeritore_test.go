package conoscenza

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/findingkit"
	"go-va-continous-scanner/services/findings"
	"go-va-continous-scanner/services/relazioni"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	gormlogger "gorm.io/gorm/logger"
)

// nuovoDBIngest apre un SQLite con le tabelle che servono all'ingest: il grafo
// (relazioni, workflow, nodi) e la dimensione vettoriale (vettore_docs).
func nuovoDBIngest(t *testing.T) *gorm.DB {
	t.Helper()
	db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "ingest.db")), &gorm.Config{Logger: gormlogger.Discard})
	require.NoError(t, err)
	require.NoError(t, db.AutoMigrate(&model.Relation{}, &model.Workflow{}, &model.Node{}, &model.VettoreDoc{}))
	require.NoError(t, db.Create(&model.Workflow{Model: gorm.Model{ID: 1}, Name: "wf", Team: "rossi"}).Error)
	return db
}

// usciteRelTest è l'esito di un nodo che ha emesso relazioni sulla porta
// convenzionale.
func usciteRelTest(nodeID uint, rels ...findingkit.Relazione) relazioni.Uscita {
	return relazioni.Uscita{NodeID: nodeID, Ran: true, Data: map[string]any{
		findingkit.PortaRelazioni: findingkit.RelazioniData(rels),
	}}
}

// usciteFindTest è l'esito di un nodo che ha emesso finding sulla porta
// convenzionale.
func usciteFindTest(nodeID uint, fs ...plugincontract.Finding) findings.NodeOutput {
	return findings.NodeOutput{NodeID: nodeID, Ran: true, Output: plugincontract.Output{Data: map[string]any{
		plugincontract.FindingsPort: plugincontract.FindingsData(fs),
	}}}
}

func relTest(srcID, tipo, dstID string) findingkit.Relazione {
	return findingkit.NuovaRelazione("asset", srcID, tipo, "asset", dstID)
}

func findTest(asset, key, titolo string) plugincontract.Finding {
	return plugincontract.Finding{Asset: asset, Kind: "open-port", Key: key, Title: titolo, Severity: plugincontract.SeverityHigh}
}

// TestIngestVettorialeSpentoSoloGrafo: a vettoriale spento l'ingest scrive SOLO
// il grafo (model.Relation), esattamente come oggi; nessun documento vettoriale.
func TestIngestVettorialeSpentoSoloGrafo(t *testing.T) {
	db := nuovoDBIngest(t)
	store := relazioni.NewStore(db)
	ing := NuovoIngeritore(store, NuovoGrafoRelazioni(store), indiceSpento{})
	ctx := context.Background()

	rif := RunRif{RunID: 1, WorkflowID: 1, Ambito: "", Team: "rossi", IngaggioID: 7}
	usciteRel := []relazioni.Uscita{usciteRelTest(1, relTest("a", "runs-on", "b"), relTest("b", "runs-on", "c"))}
	usciteFind := []findings.NodeOutput{usciteFindTest(1, findTest("a", "tcp/22", "SSH aperta"))}

	require.NoError(t, ing.IngerisciRun(ctx, rif, usciteRel, usciteFind))

	// Grafo scritto come oggi.
	var nRel int64
	require.NoError(t, db.Model(&model.Relation{}).Count(&nRel).Error)
	require.Equal(t, int64(2), nRel)

	// Nessun documento vettoriale: il vettoriale è OFF.
	var nDoc int64
	require.NoError(t, db.Model(&model.VettoreDoc{}).Count(&nDoc).Error)
	require.Equal(t, int64(0), nDoc, "a vettoriale spento non si indicizza nulla")
}

// TestIngestVettorialeAccesoDueDimensioni: a vettoriale acceso l'ingest scrive
// sul grafo (riuso relazioni) E indicizza relazioni e finding con la partizione
// (team + ingaggioID) del run.
func TestIngestVettorialeAccesoDueDimensioni(t *testing.T) {
	db := nuovoDBIngest(t)
	store := relazioni.NewStore(db)
	emb := &embedderFinto{versione: "m1", vettori: map[string][]float32{}}
	idx := NuovoIndiceLocale(db, emb)
	require.True(t, idx.Attivo())
	ing := NuovoIngeritore(store, NuovoGrafoRelazioni(store), idx)
	ctx := context.Background()

	rif := RunRif{RunID: 1, WorkflowID: 1, Ambito: "", Team: "rossi", IngaggioID: 7}
	usciteRel := []relazioni.Uscita{usciteRelTest(1, relTest("a", "runs-on", "b"), relTest("b", "runs-on", "c"))}
	usciteFind := []findings.NodeOutput{usciteFindTest(1,
		findTest("a", "tcp/22", "SSH aperta"),
		findTest("b", "tcp/80", "HTTP in chiaro"),
	)}

	require.NoError(t, ing.IngerisciRun(ctx, rif, usciteRel, usciteFind))

	// Grafo scritto.
	var nRel int64
	require.NoError(t, db.Model(&model.Relation{}).Count(&nRel).Error)
	require.Equal(t, int64(2), nRel)

	// Dimensione vettoriale: 2 relazioni + 2 finding = 4 documenti, tutti nella
	// partizione corretta.
	var docs []model.VettoreDoc
	require.NoError(t, db.Order("doc_id").Find(&docs).Error)
	require.Len(t, docs, 4)
	kinds := map[string]int{}
	for _, d := range docs {
		require.Equal(t, "rossi", d.Team, "ogni documento porta il team del run")
		require.Equal(t, uint(7), d.IngaggioID, "ogni documento porta l'ingaggio del run")
		require.NotEmpty(t, d.Testo)
		require.Equal(t, "m1", d.VersioneModello)
		kinds[d.Kind]++
	}
	require.Equal(t, 2, kinds["relation"])
	require.Equal(t, 2, kinds["finding"])

	// La ricerca resta nel perimetro: un altro team/ingaggio non vede nulla.
	res, err := idx.Cerca(ctx, "SSH aperta", Filtri{Team: "rossi", IngaggioID: 7}, 10)
	require.NoError(t, err)
	require.NotEmpty(t, res)
	fuori, err := idx.Cerca(ctx, "SSH aperta", Filtri{Team: "verdi", IngaggioID: 7}, 10)
	require.NoError(t, err)
	require.Empty(t, fuori)
	altroIng, err := idx.Cerca(ctx, "SSH aperta", Filtri{Team: "rossi", IngaggioID: 99}, 10)
	require.NoError(t, err)
	require.Empty(t, altroIng)
}

// TestIngestFailOpenVettoriale: se l'indicizzazione vettoriale fallisce
// (embedder in errore), il grafo resta scritto e l'ingest non propaga l'errore
// (FAIL-OPEN sul semantico).
func TestIngestFailOpenVettoriale(t *testing.T) {
	db := nuovoDBIngest(t)
	store := relazioni.NewStore(db)
	idx := NuovoIndiceLocale(db, &embedderErrore{})
	ing := NuovoIngeritore(store, NuovoGrafoRelazioni(store), idx)
	ctx := context.Background()

	rif := RunRif{RunID: 1, WorkflowID: 1, Team: "rossi", IngaggioID: 7}
	usciteRel := []relazioni.Uscita{usciteRelTest(1, relTest("a", "runs-on", "b"))}

	// Nessun errore propagato nonostante l'embedder fallisca.
	require.NoError(t, ing.IngerisciRun(ctx, rif, usciteRel, nil))

	// Il grafo è comunque scritto.
	var nRel int64
	require.NoError(t, db.Model(&model.Relation{}).Count(&nRel).Error)
	require.Equal(t, int64(1), nRel)
	// Nulla indicizzato (l'embedder ha fallito).
	var nDoc int64
	require.NoError(t, db.Model(&model.VettoreDoc{}).Count(&nDoc).Error)
	require.Equal(t, int64(0), nDoc)
}

// embedderErrore è un Embedder che fallisce sempre: serve a provare il
// fail-open della dimensione vettoriale.
type embedderErrore struct{}

func (embedderErrore) Versione() string { return "m1" }
func (embedderErrore) Embedding(context.Context, []string) ([][]float32, error) {
	return nil, context.DeadlineExceeded
}
