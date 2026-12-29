package nodo

// Chiavi canoniche della config (docs/DESIGN-POLICY.md §6, passo 6).
//
// encoding/json abbina le chiavi di un oggetto ai campi di una struct con
// strings.EqualFold quando non ce n'è una identica: "HOST", "hoſt" (U+017F,
// la s lunga) o "K" Kelvin (U+212A) al posto di "k" arrivano al campo host
// del plugin, mentre la policy, che legge la config come mappa, non le
// riconosce come bersagli. Prima di passare la config al plugin e alla
// policy l'host la riporta ai nomi dello schema del manifest, così plugin e
// policy leggono le stesse chiavi.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
)

// maxProfonditaChiavi limita la discesa nello schema e nella config.
const maxProfonditaChiavi = 64

// ChiaviCanoniche ritorna la config con le chiavi riportate ai nomi delle
// proprietà dello schema (ConfigSchema del manifest), a ogni livello: per
// ogni chiave di un oggetto che non è identica a una proprietà dello schema
// di quell'oggetto ma vi corrisponde con strings.EqualFold, la chiave
// prende il nome della proprietà. Lo schema si segue in "properties" e in
// "items" (un oggetto, o una lista per posizione). Le chiavi senza
// corrispondenza restano come sono.
//
// È un errore una chiave che, rinominata, ne trova già un'altra con lo
// stesso nome nell'oggetto (il plugin ne leggerebbe una sola, e non
// necessariamente quella che la policy ha guardato), o che corrisponde a
// più proprietà dello schema senza essere identica a nessuna.
//
// È un errore anche una config con altri dati dopo il primo valore JSON
// (`{"target":"evil.org"} {}`): i plugin che la leggono con un
// json.Decoder si fermano al primo valore, la policy con json.Unmarshal la
// trova illeggibile; le due letture non devono poter divergere.
//
// Senza nulla da rinominare la config torna identica, byte per byte; con
// uno schema assente o che non si legge, o una config che non è JSON, torna
// com'è (il plugin la rifiuterà da sé, e la policy la tratta come una
// raccolta dei bersagli incompleta).
func ChiaviCanoniche(config, schema json.RawMessage) (json.RawMessage, error) {
	if len(bytes.TrimSpace(config)) == 0 {
		return config, nil
	}
	dec := json.NewDecoder(bytes.NewReader(config))
	// UseNumber: i numeri non passano da float64, che perderebbe le cifre
	// oltre 2^53.
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return config, nil
	}
	// Dopo il primo valore ci devono essere solo spazi: un secondo Decode
	// deve dare io.EOF (con dati che non sono JSON dà un errore di sintassi,
	// che conta come dati in più).
	var resto json.RawMessage
	if err := dec.Decode(&resto); err != io.EOF {
		return nil, fmt.Errorf("config: ci sono altri dati dopo il primo valore JSON: scrivi un solo oggetto")
	}
	if len(bytes.TrimSpace(schema)) == 0 {
		return config, nil
	}
	var sc map[string]any
	if err := json.Unmarshal(schema, &sc); err != nil || sc == nil {
		return config, nil
	}
	nv, cambiata, err := ChiaviCanonicheDi(v, sc)
	if err != nil {
		return nil, err
	}
	if !cambiata {
		return config, nil
	}
	b, err := json.Marshal(nv)
	if err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	return b, nil
}

// ChiaviCanonicheDi è ChiaviCanoniche su un valore già decodificato (come lo
// dà encoding/json in un any) e uno schema decodificato. cambiata dice se
// qualche chiave è stata rinominata; il valore ritornato è allora una copia,
// e quello passato non si tocca.
func ChiaviCanonicheDi(v any, schema map[string]any) (out any, cambiata bool, err error) {
	return canonica(v, schema, "", 0)
}
