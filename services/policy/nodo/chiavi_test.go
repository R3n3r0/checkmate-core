package nodo

import (
	"encoding/json"
	"strings"
	"testing"
)

// schemaChiavi ha una proprietà annidata, una lista di oggetti e una lista
// per posizione.
const schemaChiavi = `{"type":"object","properties":{
	"host":{"type":"string"},
	"kind":{"type":"string"},
	"opts":{"type":"object","properties":{"target":{"type":"string"}}},
	"watches":{"type":"array","items":{"type":"object","properties":{"sni":{"type":"string"},"target":{"type":"string"}}}},
	"coppia":{"type":"array","items":[{"type":"object","properties":{"url":{"type":"string"}}}]}
}}`

// TestChiaviCanoniche: le chiavi che encoding/json abbinerebbe a una
// proprietà con EqualFold prendono il suo nome, a ogni livello; un doppione
// è un errore; il resto non cambia.
func TestChiaviCanoniche(t *testing.T) {
	casi := []struct{ nome, config, atteso string }{
		{"s lunga", "{\"hoſt\":\"evil.com\"}", `{"host":"evil.com"}`},
		{"Kelvin", "{\"Kind\":\"x\"}", `{"kind":"x"}`},
		{"maiuscole", `{"HOST":"evil.com","Opts":{"TARGET":"a.example.com"}}`, `{"host":"evil.com","opts":{"target":"a.example.com"}}`},
		// "targeſ" resta: ſ è una s, non una t.
		{"annidato", "{\"opts\":{\"targeſ\":1,\"tarGet\":\"evil.com\"}}", `{"opts":{"target":"evil.com","targeſ":1}}`},
		{"items", `{"watches":[{"SNI":"evil.com"},{"target":"ok.example.com","Sni":"b.example.com"}]}`, `{"watches":[{"sni":"evil.com"},{"sni":"b.example.com","target":"ok.example.com"}]}`},
		{"items per posizione", `{"coppia":[{"URL":"https://evil.com/"},{"URL":"resta"}]}`, `{"coppia":[{"url":"https://evil.com/"},{"URL":"resta"}]}`},
		{"senza corrispondenza", `{"altro":1,"Altro2":{"HOST":"x"}}`, `{"altro":1,"Altro2":{"HOST":"x"}}`},
		{"numeri grandi", `{"HOST":"a.example.com","n":12345678901234567890}`, `{"host":"a.example.com","n":12345678901234567890}`},
	}
	for _, c := range casi {
		got, err := ChiaviCanoniche(json.RawMessage(c.config), json.RawMessage(schemaChiavi))
		if err != nil {
			t.Fatalf("%s: %v", c.nome, err)
		}
		if string(got) != c.atteso {
			t.Errorf("%s: %s, atteso %s", c.nome, got, c.atteso)
		}
	}
}

// TestChiaviCanonicheDoppioni: una chiave che, rinominata, trova la chiave
// canonica (o un'altra rinominata) nello stesso oggetto ferma il nodo.
func TestChiaviCanonicheDoppioni(t *testing.T) {
	for nome, config := range map[string]string{
		"canonica e s lunga":   "{\"host\":\"ok.example.com\",\"hoſt\":\"evil.com\"}",
		"canonica e maiuscole": `{"HOST":"evil.com","host":"ok.example.com"}`,
		"due varianti":         "{\"HOST\":\"evil.com\",\"hoſt\":\"evil2.com\"}",
		"annidato":             `{"opts":{"target":"ok.example.com","Target":"evil.com"}}`,
		"items":                `{"watches":[{"sni":"a.example.com"},{"sni":"ok.example.com","SNI":"evil.com"}]}`,
	} {
		got, err := ChiaviCanoniche(json.RawMessage(config), json.RawMessage(schemaChiavi))
		if err == nil {
			t.Errorf("%s: nessun errore, config %s", nome, got)
			continue
		}
		if !strings.Contains(err.Error(), "tienine una sola") {
			t.Errorf("%s: %v", nome, err)
		}
	}
	// Una chiave che corrisponde a due proprietà senza essere nessuna delle
	// due è ambigua.
	_, err := ChiaviCanoniche(json.RawMessage(`{"HOST":"x"}`), json.RawMessage(`{"properties":{"host":{},"Host":{}}}`))
	if err == nil || !strings.Contains(err.Error(), "più campi dello schema") {
		t.Errorf("ambigua: %v", err)
	}
	// Identica a una delle due: nessun dubbio.
	got, err := ChiaviCanoniche(json.RawMessage(`{"Host":"x"}`), json.RawMessage(`{"properties":{"host":{},"Host":{}}}`))
	if err != nil || string(got) != `{"Host":"x"}` {
		t.Errorf("identica: %s %v", got, err)
	}
}

// TestChiaviCanonicheInvariata: senza nulla da rinominare, con uno schema
// assente o che non si legge, o una config che non è un oggetto JSON, la
// config torna identica byte per byte.
func TestChiaviCanonicheInvariata(t *testing.T) {
	config := "{ \"host\" : \"ok.example.com\",\n \"n\": 1.50 }"
	for nome, schema := range map[string]string{
		"già canonica":     schemaChiavi,
		"schema assente":   ``,
		"schema null":      `null`,
		"schema non JSON":  `{"properties":`,
		"schema lista":     `[1,2]`,
		"senza properties": `{"type":"object"}`,
		"properties male":  `{"properties":"host"}`,
		"proprietà male":   `{"properties":{"opts":"x"}}`,
	} {
		got, err := ChiaviCanoniche(json.RawMessage(config), json.RawMessage(schema))
		if err != nil || string(got) != config {
			t.Errorf("%s: %q %v", nome, got, err)
		}
	}
	for _, config := range []string{``, `null`, `"HOST"`, `[{"HOST":1}]`, `{"HOST":`} {
		got, err := ChiaviCanoniche(json.RawMessage(config), json.RawMessage(schemaChiavi))
		if err != nil || string(got) != config {
			t.Errorf("config %q: %q %v", config, got, err)
		}
	}
	// Uno schema senza properties non rinomina: "HOST" resta, e il plugin
	// lo leggerebbe come host. È il caso dei plugin senza schema, che la
	// policy legge comunque dai nomi del vocabolario.
	got, _ := ChiaviCanoniche(json.RawMessage(`{"HOST":"x"}`), json.RawMessage(`{"type":"object"}`))
	if string(got) != `{"HOST":"x"}` {
		t.Errorf("senza properties: %s", got)
	}
}

// TestChiaviCanonicheDiNonTocca: ChiaviCanonicheDi lavora su una copia.
func TestChiaviCanonicheDiNonTocca(t *testing.T) {
	var sc map[string]any
	if err := json.Unmarshal([]byte(schemaChiavi), &sc); err != nil {
		t.Fatal(err)
	}
	v := map[string]any{"HOST": "evil.com", "watches": []any{map[string]any{"SNI": "a"}}}
	out, cambiata, err := ChiaviCanonicheDi(v, sc)
	if err != nil || !cambiata {
		t.Fatalf("%v %v", cambiata, err)
	}
	if _, ok := v["HOST"]; !ok {
		t.Error("l'originale è cambiato")
	}
	if _, ok := v["watches"].([]any)[0].(map[string]any)["SNI"]; !ok {
		t.Error("l'originale annidato è cambiato")
	}
	m := out.(map[string]any)
	if m["host"] != "evil.com" || m["watches"].([]any)[0].(map[string]any)["sni"] != "a" {
		t.Errorf("%v", out)
	}
}

// TestChiaviCanonicheComeEncodingJSON: le chiavi che encoding/json porta a
// un campo con EqualFold sono quelle che ChiaviCanoniche rinomina; dopo, la
// mappa che legge la policy ha la chiave del campo.
func TestChiaviCanonicheComeEncodingJSON(t *testing.T) {
	schema := json.RawMessage(`{"properties":{"host":{"type":"string"},"kind":{"type":"string"}}}`)
	for _, config := range []string{"{\"hoſt\":\"evil.com\"}", `{"HOST":"evil.com"}`, `{"hOsT":"evil.com"}`, "{\"Kind\":\"evil.com\"}"} {
		var plugin struct {
			Host string `json:"host"`
			Kind string `json:"kind"`
		}
		if err := json.Unmarshal([]byte(config), &plugin); err != nil || plugin.Host+plugin.Kind != "evil.com" {
			t.Fatalf("%s: encoding/json non la abbina più (%+v, %v): il controllo va rivisto", config, plugin, err)
		}
		got, err := ChiaviCanoniche(json.RawMessage(config), schema)
		if err != nil {
			t.Fatal(err)
		}
		var vista map[string]any
		if err := json.Unmarshal(got, &vista); err != nil {
			t.Fatal(err)
		}
		if vista["host"] != "evil.com" && vista["kind"] != "evil.com" {
			t.Errorf("%s: la policy vede %v", config, vista)
		}
	}
}

// TestChiaviCanonicheDatiDopo: dati dopo il primo valore JSON sono un
// errore, con o senza schema: un json.Decoder del plugin leggerebbe il
// primo valore, la policy con json.Unmarshal nessuno.
func TestChiaviCanonicheDatiDopo(t *testing.T) {
	for _, schema := range []string{schemaChiavi, ``, `non è json`} {
		for _, config := range []string{
			`{"host":"evil.org"} {}`,
			`{"host":"evil.org"}]`,
			`{"host":"evil.org"}garbage`,
			`{"host":"evil.org"} null`,
			"{\"hoſt\":\"evil.org\"} {}",
		} {
			got, err := ChiaviCanoniche(json.RawMessage(config), json.RawMessage(schema))
			if err == nil || !strings.Contains(err.Error(), "dopo il primo valore") {
				t.Errorf("schema %q, config %s: %s, %v", schema, config, got, err)
			}
		}
	}
	// Spazi in coda vanno bene, e la config torna identica.
	config := "{\"host\":\"ok.example.com\"} \n\t"
	if got, err := ChiaviCanoniche(json.RawMessage(config), json.RawMessage(schemaChiavi)); err != nil || string(got) != config {
		t.Fatalf("spazi in coda: %q, %v", got, err)
	}
}
