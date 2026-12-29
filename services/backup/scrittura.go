package backup

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"

	"gorm.io/gorm"
	"gorm.io/gorm/schema"
)

// scriviRighe legge le righe fino alla chiusura e le inserisce a lotti.
// Ritorna la chiusura letta.
func scriviRighe(ctx context.Context, tx *gorm.DB, dec *json.Decoder, testa Intestazione,
	conosciute map[string]*schema.Schema, ordine map[string]int, conti map[string]int64) (voceLetta, error) {

	nelFile := map[string]bool{}
	for _, t := range testa.Tabelle {
		nelFile[t] = true
	}
	var (
		corrente *schema.Schema
		buffer   []map[string]any
		ultima   = -1
	)
	svuota := func() error {
		if corrente == nil || len(buffer) == 0 {
			return nil
		}
		// Si scrivono mappe colonna → valore, non i modelli: con un modello
		// GORM rimpiazza i campi a zero che hanno un default nel tag (Enabled
		// false diventerebbe il default true), anche con Select("*").
		if err := tx.Table(corrente.Table).Create(&buffer).Error; err != nil {
			return fmt.Errorf("scrittura nella tabella %s: %w", corrente.Table, err)
		}
		buffer = nil
		return nil
	}

	for {
		if err := ctx.Err(); err != nil {
			return voceLetta{}, err
		}
		var v voceLetta
		if err := dec.Decode(&v); err != nil {
			if errors.Is(err, io.EOF) {
				return voceLetta{}, errors.New("backup troncato: manca la riga di chiusura")
			}
			return voceLetta{}, fmt.Errorf("riga del backup illeggibile: %w", err)
		}
		if v.Fine {
			if err := svuota(); err != nil {
				return voceLetta{}, err
			}
			// Dopo la chiusura non deve esserci altro.
			var extra json.RawMessage
			if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
				return voceLetta{}, errors.New("dati dopo la riga di chiusura del backup")
			}
			return v, nil
		}
		s, ok := conosciute[v.Tabella]
		if !ok || !nelFile[v.Tabella] {
			return voceLetta{}, fmt.Errorf("riga della tabella %q, che l'intestazione non elenca", v.Tabella)
		}
		if s != corrente {
			if ordine[v.Tabella] < ultima {
				return voceLetta{}, fmt.Errorf("tabella %s fuori ordine nel backup", v.Tabella)
			}
			if err := svuota(); err != nil {
				return voceLetta{}, err
			}
			corrente, ultima = s, ordine[v.Tabella]
		}
		riga, err := decodificaRiga(s, v.Riga)
		if err != nil {
			return voceLetta{}, fmt.Errorf("tabella %s, riga %d: %w", s.Table, conti[s.Table]+1, err)
		}
		buffer = append(buffer, riga)
		conti[s.Table]++
		if len(buffer) >= lotto {
			if err := svuota(); err != nil {
				return voceLetta{}, err
			}
		}
	}
}

// decodificaRiga converte la riga nei tipi dei campi del modello: ogni
// colonna si decodifica col tipo del campo che ha quel nome di colonna (un
// tempo torna time.Time, un ID nullo un *uint nil). Una colonna che questo
// checkmate non conosce è un errore: ignorarla perderebbe dati in silenzio.
// Una colonna assente prende il default del database.
func decodificaRiga(s *schema.Schema, riga map[string]json.RawMessage) (map[string]any, error) {
	if len(riga) == 0 {
		return nil, errors.New("riga vuota")
	}
	out := make(map[string]any, len(riga))
	for nome, grezzo := range riga {
		f, ok := s.FieldsByDBName[nome]
		if !ok {
			return nil, fmt.Errorf("colonna sconosciuta %q", nome)
		}
		p := reflect.New(f.FieldType)
		if err := json.Unmarshal(grezzo, p.Interface()); err != nil {
			return nil, fmt.Errorf("colonna %s: %w", nome, err)
		}
		out[nome] = p.Elem().Interface()
	}
	return out, nil
}

// verificaChiusura confronta i conti della chiusura con le righe lette.
func verificaChiusura(c voceLetta, testa Intestazione, letti map[string]int64) error {
	for _, t := range testa.Tabelle {
		atteso, ok := c.Righe[t]
		if !ok {
			return fmt.Errorf("la chiusura del backup non conta la tabella %s", t)
		}
		if atteso != letti[t] {
			return fmt.Errorf("tabella %s: la chiusura dice %d righe, il file ne contiene %d", t, atteso, letti[t])
		}
	}
	for t := range c.Righe {
		if !contiene(testa.Tabelle, t) {
			return fmt.Errorf("la chiusura del backup conta la tabella %s, che l'intestazione non elenca", t)
		}
	}
	return nil
}

func contiene(xs []string, x string) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}

// riallineaSequenze porta le sequenze di Postgres oltre l'ID più alto
// ripristinato: gli insert con ID espliciti non le fanno avanzare, e il primo
// insert del server dopo il ripristino andrebbe in conflitto sulla chiave.
// MySQL e SQLite riallineano l'auto increment da soli.
func riallineaSequenze(tx *gorm.DB, nomi []string, conosciute map[string]*schema.Schema) error {
	for _, nome := range nomi {
		s := conosciute[nome]
		pk := s.PrioritizedPrimaryField
		if pk == nil || pk.DataType != schema.Uint && pk.DataType != schema.Int {
			continue // chiave testuale (settings): nessuna sequenza
		}
		// I nomi vengono dagli schemi dei modelli, non dal file.
		q := fmt.Sprintf(`SELECT setval(pg_get_serial_sequence('%s', '%s'), COALESCE((SELECT MAX(%q) FROM %q), 0) + 1, false)`,
			s.Table, pk.DBName, pk.DBName, s.Table)
		if err := tx.Exec(q).Error; err != nil {
			return fmt.Errorf("riallineamento della sequenza di %s: %w", s.Table, err)
		}
	}
	return nil
}
