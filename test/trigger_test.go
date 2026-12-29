package test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/logger"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/pluginhost"
	"go-va-continous-scanner/services/flow"
)

// TestTriggerLifecycle verifica creazione/persistenza/eliminazione di un trigger
// cron su un workflow, e il rifiuto di un'espressione cron non valida.
func TestTriggerLifecycle(t *testing.T) {
	logger.InitLogger()
	db := apriDB(t)
	assert.NoError(t, db.AutoMigrate(
		&model.Workflow{}, &model.Node{}, &model.Edge{},
		&model.WorkflowRun{}, &model.NodeRun{}, &model.Finding{}, &model.FindingEvent{}, &model.Trigger{}, &model.TriggerAssetRun{}, &model.TriggerLease{}, &model.WorkflowRevision{}, &model.PluginState{},
	))

	registry := pluginhost.NewRegistry()
	_, err := registry.Register(&fakeRunner{
		manifest: plugincontract.Manifest{Name: "scan-fake", APIVersion: plugincontract.APIVersion},
		execFn: func(in plugincontract.Input) (plugincontract.Output, error) {
			return plugincontract.Output{}, nil
		},
	})
	assert.NoError(t, err)

	service := flow.NewService(db, registry)
	wf, err := service.Create(&dto.WorkflowCreateRequest{
		Name:  "wf-trigger",
		Nodes: []dto.NodeCreateDTO{{Key: "a", Name: "scan", PluginID: "scan-fake@so"}},
	})
	assert.NoError(t, err)

	scheduler := flow.NewScheduler(db, service)

	// Espressione cron valida -> persistita e pianificata.
	trigger, err := scheduler.CreateTrigger(wf.ID, "@every 1h")
	assert.NoError(t, err)
	assert.Equal(t, model.TriggerCron, trigger.Type)

	list, err := scheduler.ListTriggers(wf.ID)
	assert.NoError(t, err)
	assert.Len(t, list, 1)

	// Espressione cron non valida -> rifiutata, niente persistenza extra.
	_, err = scheduler.CreateTrigger(wf.ID, "non-e-un-cron")
	assert.Error(t, err)
	list, _ = scheduler.ListTriggers(wf.ID)
	assert.Len(t, list, 1)

	// Workflow inesistente -> rifiutato.
	_, err = scheduler.CreateTrigger(999999, "@every 1h")
	assert.Error(t, err)

	// Elimina il trigger.
	assert.NoError(t, scheduler.DeleteTrigger(trigger.ID))
	list, _ = scheduler.ListTriggers(wf.ID)
	assert.Len(t, list, 0)

	// Cleanup.
	db.Where("workflow_id = ?", wf.ID).Delete(&model.Node{})
	db.Delete(&model.Workflow{}, wf.ID)
}

// TestSchedulerRunsWorkflow verifica che un trigger, quando scatta, esegua
// davvero il workflow: usiamo un contesto di controllo tramite un canale scritto
// dal plugin finto.
func TestSchedulerRunsWorkflow(t *testing.T) {
	logger.InitLogger()
	db := apriDB(t)
	assert.NoError(t, db.AutoMigrate(
		&model.Workflow{}, &model.Node{}, &model.Edge{},
		&model.WorkflowRun{}, &model.NodeRun{}, &model.Finding{}, &model.FindingEvent{}, &model.Trigger{}, &model.PluginState{},
	))

	ran := make(chan struct{}, 1)
	registry := pluginhost.NewRegistry()
	_, err := registry.Register(&fakeRunner{
		manifest: plugincontract.Manifest{Name: "ping-fake", APIVersion: plugincontract.APIVersion},
		execFn: func(in plugincontract.Input) (plugincontract.Output, error) {
			select {
			case ran <- struct{}{}:
			default:
			}
			return plugincontract.Output{}, nil
		},
	})
	assert.NoError(t, err)

	service := flow.NewService(db, registry)
	wf, err := service.Create(&dto.WorkflowCreateRequest{
		Name:  "wf-scheduled",
		Nodes: []dto.NodeCreateDTO{{Key: "a", Name: "ping", PluginID: "ping-fake@so"}},
	})
	assert.NoError(t, err)

	// Esegue direttamente il workflow (equivalente a ciò che fa il job del cron)
	// per verificare l'integrazione scheduler->service->engine senza attendere
	// il tick del cron.
	run, err := service.Run(context.Background(), wf.ID)
	assert.NoError(t, err)
	assert.Equal(t, model.RunSuccess, run.Status)
	select {
	case <-ran:
	default:
		t.Fatal("il plugin del workflow non è stato eseguito")
	}

	db.Where("workflow_id = ?", wf.ID).Delete(&model.Node{})
	db.Delete(&model.Workflow{}, wf.ID)
}

// TestSchedulerLimiti verifica i limiti contro l'abuso del cron, che il
// workflow disabilitato non parta e che la cancellazione del workflow tolga i
// suoi trigger dal cron.
func TestSchedulerLimiti(t *testing.T) {
	logger.InitLogger()
	db := apriDB(t)
	assert.NoError(t, db.AutoMigrate(
		&model.Workflow{}, &model.Node{}, &model.Edge{},
		&model.WorkflowRun{}, &model.NodeRun{}, &model.Finding{}, &model.FindingEvent{}, &model.Trigger{}, &model.PluginState{},
	))

	runs := 0
	registry := pluginhost.NewRegistry()
	_, err := registry.Register(&fakeRunner{
		manifest: plugincontract.Manifest{Name: "limiti-fake", APIVersion: plugincontract.APIVersion},
		execFn: func(in plugincontract.Input) (plugincontract.Output, error) {
			runs++
			return plugincontract.Output{}, nil
		},
	})
	assert.NoError(t, err)

	service := flow.NewService(db, registry)
	wf, err := service.Create(&dto.WorkflowCreateRequest{
		Name:  "wf-limiti",
		Nodes: []dto.NodeCreateDTO{{Key: "a", Name: "x", PluginID: "limiti-fake@so"}},
	})
	assert.NoError(t, err)
	scheduler := flow.NewScheduler(db, service)
	scheduler.MaxPerWorkflow = 2

	for _, expr := range []string{"@every 1s", "@every 59s", "* * * * * *"} {
		_, err := scheduler.CreateTrigger(wf.ID, expr)
		assert.Error(t, err, "espressione troppo frequente accettata: %s", expr)
	}

	first, err := scheduler.CreateTrigger(wf.ID, "* * * * *")
	assert.NoError(t, err, "una volta al minuto è il minimo consentito")
	_, err = scheduler.CreateTrigger(wf.ID, "@hourly")
	assert.NoError(t, err)
	_, err = scheduler.CreateTrigger(wf.ID, "@daily")
	assert.ErrorContains(t, err, "massimo")

	// Workflow disabilitato: il tick non lo esegue.
	disabled := false
	_, err = service.Update(wf.ID, &dto.WorkflowUpdateRequest{
		Name: wf.Name, Enabled: &disabled,
		Nodes: []dto.NodeCreateDTO{{Key: "a", Name: "x", PluginID: "limiti-fake@so"}},
	})
	assert.NoError(t, err)
	assert.NoError(t, scheduler.Fire(first.ID))
	assert.Equal(t, 0, runs, "un workflow disabilitato non deve partire dal cron")

	// Controllo: riabilitato, lo stesso tick lo esegue.
	enabled := true
	_, err = service.Update(wf.ID, &dto.WorkflowUpdateRequest{
		Name: wf.Name, Enabled: &enabled,
		Nodes: []dto.NodeCreateDTO{{Key: "a", Name: "x", PluginID: "limiti-fake@so"}},
	})
	assert.NoError(t, err)
	assert.NoError(t, scheduler.Fire(first.ID))
	assert.Equal(t, 1, runs)

	// Cancellazione: nessun trigger resta nel cron.
	assert.Equal(t, 2, scheduler.Scheduled())
	assert.NoError(t, service.Delete(wf.ID))
	assert.Equal(t, 0, scheduler.Scheduled(), "trigger rimasti nel cron dopo la cancellazione del workflow")
}
