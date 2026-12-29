package migrations

import (
	"fmt"

	"go-va-continous-scanner/model"
	"gorm.io/gorm"
)

// ingaggio0003 crea la tabella degli ingaggi/perimetro
// (docs/DESIGN-AUDIT-PRODOTTO.md §1.3): model.Engagement, l'oggetto dentro cui
// un run agisce, approvato da una persona (services/engagementstore). È una
// tabella nuova, senza chiavi esterne: il legame run→ingaggio vive nel lancio
// salvato del run (services/runctx, services/flow), non in una colonna.
//
// Idempotente/guardata: AutoMigrate crea la tabella se manca e aggiunge solo le
// colonne mancanti. La baseline 0001 è congelata e NON referenzia
// model.Engagement, quindi su un DB nuovo è questa migrazione a creare la
// tabella; su un DB che già la aveva (riavvio, o una release successiva) è un
// no-op veloce. Forward-only (Giu nil): su SQLite togliere una tabella richiede
// di ricostruire, e una tabella in più vuota non fa danno; per tornare indietro
// si ripristina un backup.
var ingaggio0003 = Migrazione{
	ID: "0003_ingaggio",
	Su: func(tx *gorm.DB) error {
		if err := tx.AutoMigrate(&model.Engagement{}); err != nil {
			return fmt.Errorf("AutoMigrate Engagement: %w", err)
		}
		return nil
	},
	Giu: nil,
}
