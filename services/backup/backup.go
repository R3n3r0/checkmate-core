// Package backup esporta e ripristina il database di checkmate in un formato
// portabile: JSON Lines compresso con gzip, una riga per record.
//
// Il formato non dipende dal dialetto: le colonne sono quelle dei modelli
// GORM (nome della colonna → valore JSON), i tempi in RFC 3339. Un backup
// fatto su SQLite si ripristina su MySQL o Postgres e viceversa. Lo stream è:
//
//	{"format":"checkmate-backup","version":1,"created_at":…,"dialect":"sqlite","runs":false,"audit":false,"tables":[…]}
//	{"table":"hosts","row":{"id":1,"ip":"10.0.0.1",…}}
//	…
//	{"end":true,"rows":{"hosts":12,…}}
//
// L'ultima riga conta i record di ogni tabella: un file troncato (un download
// interrotto, un disco pieno) non ha la chiusura, o ha conti diversi, e il
// ripristino lo rifiuta senza scrivere nulla.
//
// Le impostazioni passano così come sono nel database: i segreti (la chiave
// LLM) restano cifrati con CHECKMATE_SECRET_KEY o secret.key, e per usarli
// dopo il ripristino serve la stessa chiave. Le sessioni SSO non si
// esportano mai: sono credenziali, e dopo un ripristino si rifà il login.
package backup

import (
	"fmt"
	"sync"

	"gorm.io/gorm"
	"gorm.io/gorm/schema"
)

// Formato è il valore di "format" nell'intestazione.
const Formato = "checkmate-backup"

// Versione è la versione del formato scritta dall'export. Il ripristino
// accetta le versioni da 1 a Versione: un file di una versione successiva
// viene da un checkmate più nuovo e potrebbe avere colonne che questo non
// conosce.
const Versione = 1

// lotto è quante righe si leggono o si scrivono per query.
const lotto = 200

// Gruppi delle tabelle facoltative.
const (
	GruppoRun   = "runs"
	GruppoAudit = "audit"
)

// Opzioni regola l'export.
type Opzioni struct {
	// Run include lo storico dei run (workflow_runs, node_runs). Senza, i
	// finding e i loro eventi restano ma puntano a run che non ci sono.
	Run bool
	// Audit include l'audit log.
	Audit bool
}

func (o Opzioni) include(t tabella) bool {
	switch t.gruppo {
	case GruppoRun:
		return o.Run
	case GruppoAudit:
		return o.Audit
	}
	return true
}

// cacheSchemi tiene gli schemi GORM già analizzati.
var cacheSchemi sync.Map

// schemaDi analizza il modello con le convenzioni di nomi del database.
func schemaDi(db *gorm.DB, modello any) (*schema.Schema, error) {
	return schema.Parse(modello, &cacheSchemi, db.NamingStrategy)
}

// Migrate crea (o aggiorna) le tabelle del backup e quelle escluse, come fa
// l'avvio del server: il ripristino può così partire da un database vuoto.
func Migrate(db *gorm.DB) error {
	for _, t := range tabelle {
		if err := db.AutoMigrate(t.modello); err != nil {
			return fmt.Errorf("creazione della tabella per %T: %w", t.modello, err)
		}
	}
	for _, m := range escluse {
		if err := db.AutoMigrate(m); err != nil {
			return fmt.Errorf("creazione della tabella per %T: %w", m, err)
		}
	}
	return nil
}
