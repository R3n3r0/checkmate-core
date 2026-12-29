package migrations

import (
	"fmt"

	"go-va-continous-scanner/logger"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/services/assetmetasync"
	"go-va-continous-scanner/services/findings"
	"gorm.io/gorm"
)

// baseline0001 è la fotografia dello schema al passaggio alle migrazioni
// versionate: l'AutoMigrate di tutti i modelli più le migrazioni di dati che
// prima stavano dentro migrate(). È idempotente — ogni passo non distruttivo
// ha la sua guardia — così gira su un DB vuoto e, se mai rieseguita, su uno
// già allineato. Su un DB inizializzato prima del framework NON viene
// rieseguita: Esegui la adotta (inserisce solo la riga in schema_migrations).
// Da qui in poi è congelata: le modifiche di schema future sono nuove
// migrazioni (0002...), mai ritocchi a questa. Poiché Su usa AutoMigrate sui
// modelli vivi, su un DB nuovo crea già lo schema più recente; perciò ogni
// migrazione successiva deve essere idempotente/guardata, così è un no-op
// quando gira su un DB appena creato da 0001.
var baseline0001 = Migrazione{
	ID: IDBaseline,
	Su: func(tx *gorm.DB) error {
		// Inventario degli asset.
		if err := tx.AutoMigrate(&model.Host{}); err != nil {
			return fmt.Errorf("AutoMigrate Host: %w", err)
		}
		if err := tx.AutoMigrate(&model.Service{}); err != nil {
			return fmt.Errorf("AutoMigrate Service: %w", err)
		}
		if err := tx.AutoMigrate(&model.PortEnable{}); err != nil {
			return fmt.Errorf("AutoMigrate PortEnable: %w", err)
		}

		// Modello generico del flow (n8n-like).
		if err := tx.AutoMigrate(&model.Workflow{}); err != nil {
			return fmt.Errorf("AutoMigrate Workflow: %w", err)
		}
		if err := tx.AutoMigrate(&model.WorkflowRevision{}); err != nil {
			return fmt.Errorf("AutoMigrate WorkflowRevision: %w", err)
		}
		if err := tx.AutoMigrate(&model.Node{}); err != nil {
			return fmt.Errorf("AutoMigrate Node: %w", err)
		}
		if err := tx.AutoMigrate(&model.Edge{}); err != nil {
			return fmt.Errorf("AutoMigrate Edge: %w", err)
		}
		if err := tx.AutoMigrate(&model.WorkflowRun{}); err != nil {
			return fmt.Errorf("AutoMigrate WorkflowRun: %w", err)
		}
		if err := tx.AutoMigrate(&model.NodeRun{}); err != nil {
			return fmt.Errorf("AutoMigrate NodeRun: %w", err)
		}
		// Richieste di approvazione di approval-gate@builtin (run WAITING).
		if err := tx.AutoMigrate(&model.Approval{}); err != nil {
			return fmt.Errorf("AutoMigrate Approval: %w", err)
		}
		if err := tx.AutoMigrate(&model.InstalledPlugin{}); err != nil {
			return fmt.Errorf("AutoMigrate InstalledPlugin: %w", err)
		}
		if err := tx.AutoMigrate(&model.Trigger{}); err != nil {
			return fmt.Errorf("AutoMigrate Trigger: %w", err)
		}
		if err := tx.AutoMigrate(&model.TriggerAssetRun{}); err != nil {
			return fmt.Errorf("AutoMigrate TriggerAssetRun: %w", err)
		}
		if err := tx.AutoMigrate(&model.TriggerLease{}); err != nil {
			return fmt.Errorf("AutoMigrate TriggerLease: %w", err)
		}
		// Stato persistente dei nodi che lo dichiarano (Manifest.State).
		if err := tx.AutoMigrate(&model.PluginState{}); err != nil {
			return fmt.Errorf("AutoMigrate PluginState: %w", err)
		}
		// Lo stato è per ambito (workflow, nodo, scope): il vecchio indice unico
		// su (workflow, nodo) impedirebbe il secondo ambito di un nodo.
		if tx.Migrator().HasIndex(&model.PluginState{}, model.IndiceVecchioPluginState) {
			if err := tx.Migrator().DropIndex(&model.PluginState{}, model.IndiceVecchioPluginState); err != nil {
				return fmt.Errorf("drop index %s: %w", model.IndiceVecchioPluginState, err)
			}
		}
		// Relazioni materializzate dei nodi (porta relations), per exposure-graph.
		if err := tx.AutoMigrate(&model.Relation{}); err != nil {
			return fmt.Errorf("AutoMigrate Relation: %w", err)
		}

		// Finding persistiti con la loro storia, e audit log.
		if err := tx.AutoMigrate(&model.Finding{}); err != nil {
			return fmt.Errorf("AutoMigrate Finding: %w", err)
		}
		// La colonna host è arrivata dopo: i finding già salvati la ricevono
		// qui. Aggiorna solo le righe con host vuoto, quindi su un DB già
		// allineato è uno scan a vuoto.
		n, err := findings.BackfillHosts(tx)
		if err != nil {
			return fmt.Errorf("backfill host dei finding: %w", err)
		}
		if n > 0 {
			logger.LogInfo(fmt.Sprintf("migrazione: host calcolato per %d finding", n))
		}
		if err := tx.AutoMigrate(&model.FindingEvent{}); err != nil {
			return fmt.Errorf("AutoMigrate FindingEvent: %w", err)
		}
		// Triage dei finding: storia delle decisioni e commenti.
		if err := tx.AutoMigrate(&model.FindingTriageEvent{}); err != nil {
			return fmt.Errorf("AutoMigrate FindingTriageEvent: %w", err)
		}
		if err := tx.AutoMigrate(&model.FindingComment{}); err != nil {
			return fmt.Errorf("AutoMigrate FindingComment: %w", err)
		}
		// Metadati degli host dei finding: proprietario, tag, criticità.
		// Un database di prima degli stati degli asset: la colonna status
		// nasce con il default confirmed, ma gli host scritti da
		// asset-meta-sync senza che una persona li abbia toccati dopo non sono
		// stati confermati da nessuno, e senza correzione i trigger sugli
		// asset li scansionerebbero. La guardia va calcolata PRIMA
		// dell'AutoMigrate corrispondente.
		primaDegliStati := tx.Migrator().HasTable(&model.AssetMeta{}) &&
			!tx.Migrator().HasColumn(&model.AssetMeta{}, "Status")
		if err := tx.AutoMigrate(&model.AssetMeta{}); err != nil {
			return fmt.Errorf("AutoMigrate AssetMeta: %w", err)
		}
		if primaDegliStati {
			res := tx.Model(&model.AssetMeta{}).
				Where("updated_by LIKE ?", "workflow % ("+assetmetasync.Nome+", run %)").
				Update("status", model.AssetDiscovered)
			if res.Error != nil {
				return fmt.Errorf("stato degli asset sincronizzati prima degli stati: %w", res.Error)
			}
			if res.RowsAffected > 0 {
				logger.LogInfo(fmt.Sprintf("asset da sincronizzazione marcati da confermare: %d", res.RowsAffected))
			}
		}
		if err := tx.AutoMigrate(&model.AuditEvent{}); err != nil {
			return fmt.Errorf("AutoMigrate AuditEvent: %w", err)
		}

		// Utenti e sessioni dell'accesso con SSO.
		if err := tx.AutoMigrate(&model.User{}); err != nil {
			return fmt.Errorf("AutoMigrate User: %w", err)
		}
		if err := tx.AutoMigrate(&model.Session{}); err != nil {
			return fmt.Errorf("AutoMigrate Session: %w", err)
		}
		if err := tx.AutoMigrate(&model.APIKey{}); err != nil {
			return fmt.Errorf("AutoMigrate APIKey: %w", err)
		}
		// Regole di policy scritte dalla console (services/policystore).
		if err := tx.AutoMigrate(&model.PolicyRule{}); err != nil {
			return fmt.Errorf("AutoMigrate PolicyRule: %w", err)
		}
		// Modalità del controllo dei bersagli per team.
		if err := tx.AutoMigrate(&model.PolicyTargetMode{}); err != nil {
			return fmt.Errorf("AutoMigrate PolicyTargetMode: %w", err)
		}

		// Impostazioni modificabili dalla console (modello LLM dell'agente).
		if err := tx.AutoMigrate(&model.Setting{}); err != nil {
			return fmt.Errorf("AutoMigrate Setting: %w", err)
		}
		return nil
	},
	// Forward-only: azzerare lo schema di baseline non ha un inverso sensato;
	// per tornare a un DB vuoto si ricrea il database.
	Giu: nil,
}
