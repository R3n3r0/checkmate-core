package findings

import (
	"database/sql/driver"
	"fmt"
	"time"
)

// dbTime legge il risultato di max(last_seen): Postgres e MySQL lo danno
// come time.Time, SQLite come testo, perché un'espressione non ha il tipo
// della colonna.
type dbTime struct{ time.Time }

// Formati del testo di SQLite: quello con cui il driver salva le date e
// quelli più comuni.
var dbTimeLayouts = []string{
	"2006-01-02 15:04:05.999999999-07:00",
	"2006-01-02 15:04:05.999999999Z07:00",
	time.RFC3339Nano,
	"2006-01-02 15:04:05.999999999",
	"2006-01-02T15:04:05.999999999",
}

func (t *dbTime) Scan(v any) error {
	switch x := v.(type) {
	case nil:
		t.Time = time.Time{}
		return nil
	case time.Time:
		t.Time = x.UTC()
		return nil
	case []byte:
		return t.parse(string(x))
	case string:
		return t.parse(x)
	}
	return fmt.Errorf("data non riconosciuta: %T", v)
}

func (t *dbTime) parse(s string) error {
	for _, l := range dbTimeLayouts {
		if p, err := time.Parse(l, s); err == nil {
			t.Time = p.UTC()
			return nil
		}
	}
	return fmt.Errorf("data non riconosciuta: %q", s)
}

// Value completa sql.Scanner: senza, gorm non accetta il tipo in una Scan.
func (t dbTime) Value() (driver.Value, error) { return t.Time, nil }
