package migrations

import (
	"fmt"

	"go-va-continous-scanner/model"
	"gorm.io/gorm"
)

// promemoriaPolicy0002 aggiunge model.Approval.PromemoriaPolicyInviatoAt: la
// colonna (nullable) che registra quando è partito il promemoria pre-scadenza
// di una richiesta della policy (services/notifier). L'UPDATE condizionato su
// questa colonna fa sì che il promemoria parta una volta sola.
//
// Idempotente: AutoMigrate aggiunge la colonna solo se manca, quindi su un DB
// appena creato da 0001 (che ha già i modelli vivi, colonna compresa) è un
// no-op.
var promemoriaPolicy0002 = Migrazione{
	ID: "0002_promemoria_policy",
	Su: func(tx *gorm.DB) error {
		if err := tx.AutoMigrate(&model.Approval{}); err != nil {
			return fmt.Errorf("AutoMigrate Approval (promemoria policy): %w", err)
		}
		return nil
	},
	// Forward-only: su SQLite togliere una colonna richiede di ricostruire la
	// tabella, e una colonna vuota non fa danno. Per tornare indietro si
	// ripristina un backup.
	Giu: nil,
}
