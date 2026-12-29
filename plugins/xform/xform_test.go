package xform

import (
	"encoding/json"
	"testing"
)

func fixture(t *testing.T) any {
	t.Helper()
	const raw = `{
      "drift": {"host":"127.0.0.1","unexpected_open":[8080,9000],"missing_open":[]},
      "conteggio": 2,
      "attivo": true,
      "nota": ""
    }`
	var v any
	if err := json.Unmarshal([]byte(raw), &v); err != nil {
		t.Fatalf("fixture non valida: %v", err)
	}
	return v
}

func TestLookup(t *testing.T) {
	dati := fixture(t)

	casi := []struct {
		path    string
		trovato bool
		atteso  string
	}{
		{"", true, ""}, // percorso vuoto: il valore stesso
		{"drift.host", true, "127.0.0.1"},
		{"drift.unexpected_open.0", true, "8080"},
		{"drift.unexpected_open.1", true, "9000"},
		{"drift.unexpected_open.9", false, ""}, // indice fuori range
		{"drift.inesistente", false, ""},       // campo assente
		{"drift.host.ancora", false, ""},       // si scende oltre una foglia
		{"conteggio", true, "2"},               // i numeri non devono diventare 2.000000
	}
	for _, c := range casi {
		t.Run(c.path, func(t *testing.T) {
			got, trovato := Lookup(dati, c.path)
			if trovato != c.trovato {
				t.Fatalf("trovato=%v, atteso %v", trovato, c.trovato)
			}
			if c.path != "" && trovato && ToString(got) != c.atteso {
				t.Fatalf("valore %q, atteso %q", ToString(got), c.atteso)
			}
		})
	}
}

func TestCondizione(t *testing.T) {
	dati := fixture(t)

	casi := []struct {
		nome   string
		cond   Condizione
		atteso bool
	}{
		{"exists su campo presente", Condizione{Path: "drift.host", Op: "exists"}, true},
		{"exists su campo assente", Condizione{Path: "drift.manca", Op: "exists"}, false},
		{"op vuoto vale exists", Condizione{Path: "drift.host"}, true},
		{"equals combacia", Condizione{Path: "drift.host", Op: "equals", Value: "127.0.0.1"}, true},
		{"equals non combacia", Condizione{Path: "drift.host", Op: "equals", Value: "10.0.0.1"}, false},
		{"equals su numero", Condizione{Path: "conteggio", Op: "equals", Value: "2"}, true},
		{"contains dentro lista", Condizione{Path: "drift.unexpected_open", Op: "contains", Value: "9000"}, true},
		{"contains fuori lista", Condizione{Path: "drift.unexpected_open", Op: "contains", Value: "22"}, false},
		{"contains su stringa", Condizione{Path: "drift.host", Op: "contains", Value: "127."}, true},
		{"not_empty su lista piena", Condizione{Path: "drift.unexpected_open", Op: "not_empty"}, true},
		{"not_empty su lista vuota", Condizione{Path: "drift.missing_open", Op: "not_empty"}, false},
		{"not_empty su stringa vuota", Condizione{Path: "nota", Op: "not_empty"}, false},
		{"not_empty su booleano vero", Condizione{Path: "attivo", Op: "not_empty"}, true},
	}
	for _, c := range casi {
		t.Run(c.nome, func(t *testing.T) {
			got, err := c.cond.Valuta(dati)
			if err != nil {
				t.Fatalf("errore inatteso: %v", err)
			}
			if got != c.atteso {
				t.Fatalf("risultato %v, atteso %v", got, c.atteso)
			}
		})
	}
}

func TestCondizioneOperatoreIgnoto(t *testing.T) {
	if _, err := (Condizione{Path: "x", Op: "maggiore"}).Valuta(fixture(t)); err == nil {
		t.Fatal("un operatore non supportato deve produrre un errore")
	}
}

func TestCondizioneOrdine(t *testing.T) {
	dato := map[string]any{
		"epss": 0.42, "severity": "high", "porta": 8080.0, "testo": "7", "nome": "abc",
		"lista": []any{1.0}, "intero": 3, "gravita_ignota": "urgente",
	}
	casi := []struct {
		path, op, value string
		atteso          bool
	}{
		{"epss", "gte", "0.4", true},
		{"epss", ">=", "0.42", true},
		{"epss", "gt", "0.42", false},
		{"epss", "<", "0.5", true},
		{"epss", "lte", "0.1", false},
		{"porta", ">", "1024", true},
		{"testo", "gte", "7", true}, // numero in forma testuale
		{"intero", "lt", "4", true},
		{"severity", "gte", "high", true},
		{"severity", "gte", "CRITICAL", false},
		{"severity", ">", "medium", true},
		{"severity", "<=", "low", false},
		{"nome", "gt", "1", false},  // non numerico: non passa
		{"lista", "gt", "0", false}, // lista: non passa
		{"gravita_ignota", "gte", "low", false},
		{"epss", "gte", "low", false}, // numero contro gravita'
		{"assente", "gte", "0", false},
	}
	for _, c := range casi {
		ok, err := Condizione{Path: c.path, Op: c.op, Value: c.value}.Valuta(dato)
		if err != nil {
			t.Fatalf("%+v: %v", c, err)
		}
		if ok != c.atteso {
			t.Errorf("%s %s %s: %v, atteso %v", c.path, c.op, c.value, ok, c.atteso)
		}
	}
	// Il termine sbagliato e' un errore anche se il campo manca.
	for _, v := range []string{"", "alto", "NaN", "1e400", "0,5"} {
		if _, err := (Condizione{Path: "assente", Op: "gte", Value: v}).Valuta(dato); err == nil {
			t.Errorf("%q: atteso errore", v)
		}
	}
}

func TestConfronta(t *testing.T) {
	casi := []struct {
		a, b   any
		atteso int
	}{
		{9.0, 15.75, -1}, // come testo "15.75" < "9"
		{15.75, 9.0, 1},
		{"10", 9.0, 1}, // testo numerico
		{3, 3.0, 0},
		{"low", "high", -1},
		{"CRITICAL", "high", 1},
		{"medium", "medium", 0},
		{"abc", "abd", -1},
		{1e9, "low", -1},    // numeri prima delle gravità
		{"info", "zzz", -1}, // gravità prima dei testi
		{nil, "a", -1},      // nil e' testo vuoto
		{"1.18.0", "1.2.0", -1},
	}
	for _, c := range casi {
		if got := Confronta(c.a, c.b); got != c.atteso {
			t.Errorf("Confronta(%v, %v) = %d, atteso %d", c.a, c.b, got, c.atteso)
		}
	}
}

func TestSoloValore(t *testing.T) {
	t.Run("porta corrispondente", func(t *testing.T) {
		v, ok := SoloValore(map[string]any{"in": 42.0, "altro": 1.0}, "in")
		if !ok || ToString(v) != "42" {
			t.Fatalf("atteso 42, ottenuto %v (ok=%v)", v, ok)
		}
	})
	t.Run("nome diverso ma dato unico", func(t *testing.T) {
		v, ok := SoloValore(map[string]any{"qualcosa": "x"}, "in")
		if !ok || v != "x" {
			t.Fatalf("con un solo dato va usato quello: %v (ok=%v)", v, ok)
		}
	})
	t.Run("ambiguo senza corrispondenza", func(t *testing.T) {
		if _, ok := SoloValore(map[string]any{"a": 1, "b": 2}, "in"); ok {
			t.Fatal("con più dati e nessuna corrispondenza non si deve indovinare")
		}
	})
	t.Run("nessun dato", func(t *testing.T) {
		if _, ok := SoloValore(nil, "in"); ok {
			t.Fatal("senza dati non c'è valore")
		}
	})
}
