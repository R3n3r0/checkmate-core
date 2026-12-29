package controller

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/services/engagementstore"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	gormlogger "gorm.io/gorm/logger"
)

// TestVistaDTOCanApprove: la console mostra il pulsante "approva" solo per un
// ingaggio in bozza e a chi non l'ha creato (no auto-approvazione, §2.4); il
// motivo spiega gli altri casi. È lo stesso controllo che lo store riapplica.
func TestVistaDTOCanApprove(t *testing.T) {
	bozza := engagementstore.Vista{Stato: model.EngagementDraft, CreatoDa: "mario"}

	// Chi non l'ha creato può approvarlo.
	d := vistaDTO(bozza, "lucia")
	require.True(t, d.CanApprove)
	require.Empty(t, d.Reason)

	// Chi l'ha creato no.
	d = vistaDTO(bozza, "mario")
	require.False(t, d.CanApprove)
	require.NotEmpty(t, d.Reason)

	// Un attore sconosciuto (accesso locale senza nome) no.
	d = vistaDTO(bozza, "")
	require.False(t, d.CanApprove)

	// Un ingaggio già attivo non si approva di nuovo.
	d = vistaDTO(engagementstore.Vista{Stato: model.EngagementAttivo, CreatoDa: "mario"}, "lucia")
	require.False(t, d.CanApprove)
	require.NotEmpty(t, d.Reason)
}

// TestVistaDTOSenzaSegreti: il dto porta i nomi dei riferimenti, mai valori
// (la Vista non li ha; qui si verifica che il campo passi come nomi).
func TestVistaDTOSenzaSegreti(t *testing.T) {
	v := engagementstore.Vista{
		Stato: model.EngagementDraft, CreatoDa: "mario",
		RiferimentiSegreti: []string{"SSH_PW@*.corp.example.com"},
	}
	d := vistaDTO(v, "lucia")
	require.Equal(t, []string{"SSH_PW@*.corp.example.com"}, d.RiferimentiSegreti)
}

// TestAnteprimaAvvisi: l'anteprima avvisa su un ingaggio non ancora attivo e
// su uno senza finestre (§2.7, per non lasciarlo muto per sbaglio).
func TestAnteprimaAvvisi(t *testing.T) {
	p := anteprima(engagementstore.Vista{Stato: model.EngagementDraft})
	require.Len(t, p.Avvisi, 2) // non attivo + nessuna finestra

	p = anteprima(engagementstore.Vista{Stato: model.EngagementAttivo, Finestre: []string{"lun-ven 08:00-19:00 Europe/Rome"}})
	require.Empty(t, p.Avvisi)
}

func nuovoDB(t *testing.T) *gorm.DB {
	t.Helper()
	db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "ing.db")), &gorm.Config{Logger: gormlogger.Discard})
	require.NoError(t, err)
	require.NoError(t, db.AutoMigrate(&model.WorkflowRun{}))
	return db
}

// TestRunLegati: i risultati di un ingaggio prendono solo i run il cui lancio
// lo cita, e la LIKE non confonde l'ID 1 con il 10. Porta la versione con cui
// il run è partito.
func TestRunLegati(t *testing.T) {
	db := nuovoDB(t)
	righe := []model.WorkflowRun{
		{WorkflowID: 1, Status: model.RunSuccess, Lancio: `{"tipo":"persona","ingaggio_id":1,"ingaggio_versione":2}`},
		{WorkflowID: 1, Status: model.RunRunning, Lancio: `{"ingaggio_id":10,"ingaggio_versione":1}`},
		{WorkflowID: 2, Status: model.RunFailed, Lancio: `{"tipo":"persona","nome":"mario"}`}, // senza ingaggio
	}
	for idx := range righe {
		require.NoError(t, db.Create(&righe[idx]).Error)
	}
	i := &IngaggioController{db: db}

	runs, err := i.runLegati(1, 3)
	require.NoError(t, err)
	require.Len(t, runs, 1, "solo il run legato all'ingaggio 1, non quello del 10 né quello senza ingaggio")
	require.Equal(t, uint(2), runs[0].IngaggioVersione)
	require.Equal(t, model.RunSuccess, runs[0].Status)
	require.NotNil(t, runs[0].FinishedAt, "un run concluso ha una fine")

	// L'ingaggio 10 prende il suo, in corso (nessuna fine).
	runs, err = i.runLegati(10, 1)
	require.NoError(t, err)
	require.Len(t, runs, 1)
	require.Nil(t, runs[0].FinishedAt, "un run in corso non ha una fine")
}
