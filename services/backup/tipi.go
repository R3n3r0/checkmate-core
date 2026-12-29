package backup

import (
	"encoding/json"
	"time"
)

// Intestazione è la prima riga del backup.
type Intestazione struct {
	Formato  string    `json:"format"`
	Versione int       `json:"version"`
	CreatoIl time.Time `json:"created_at"`
	// Dialetto è il database di provenienza: informativo, il formato non
	// ne dipende.
	Dialetto string   `json:"dialect"`
	Run      bool     `json:"runs"`
	Audit    bool     `json:"audit"`
	Tabelle  []string `json:"tables"`
}

// voceScritta è una riga di dati o la chiusura, come la scrive l'export.
type voceScritta struct {
	Tabella string           `json:"table,omitempty"`
	Riga    map[string]any   `json:"row,omitempty"`
	Fine    bool             `json:"end,omitempty"`
	Righe   map[string]int64 `json:"rows,omitempty"`
}

// voceLetta è una riga di dati o la chiusura, come la legge il ripristino:
// i valori restano grezzi finché non si sa in che campo vanno.
type voceLetta struct {
	Tabella string                     `json:"table"`
	Riga    map[string]json.RawMessage `json:"row"`
	Fine    bool                       `json:"end"`
	Righe   map[string]int64           `json:"rows"`
}

// Riepilogo dice quante righe per tabella sono state esportate o ripristinate.
type Riepilogo struct {
	Tabelle []string
	Righe   map[string]int64
}

// Totale è la somma delle righe.
func (r Riepilogo) Totale() int64 {
	var n int64
	for _, v := range r.Righe {
		n += v
	}
	return n
}
