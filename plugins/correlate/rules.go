package main

import (
	"bytes"
	"encoding/json"
	"fmt"

	"go-va-continous-scanner/plugincontract"
)

// Il DSL delle regole è JSON e solo JSON: condizioni su kind, key, asset,
// gravità, porta e campi delle evidenze. Nessuna espressione viene valutata,
// nessun codice eseguito: ogni operatore è uno di quelli elencati qui sotto.

// Lista è una stringa o una lista di stringhe.
type Lista []string

func (l *Lista) UnmarshalJSON(b []byte) error {
	b = bytes.TrimSpace(b)
	if len(b) > 0 && b[0] == '"' {
		var s string
		if err := json.Unmarshal(b, &s); err != nil {
			return err
		}
		*l = Lista{s}
		return nil
	}
	var ss []string
	if err := json.Unmarshal(b, &ss); err != nil {
		return fmt.Errorf("atteso un testo o una lista di testi")
	}
	*l = ss
	return nil
}

// Condizione descrive i finding che la soddisfano. Tutti i campi presenti
// devono valere (AND); un campo assente non pone vincoli.
type Condizione struct {
	Kind        Lista                      `json:"kind,omitempty"`
	Key         Lista                      `json:"key,omitempty"`
	Asset       Lista                      `json:"asset,omitempty"`
	Severity    Lista                      `json:"severity,omitempty"`
	MinSeverity string                     `json:"min_severity,omitempty"`
	MaxSeverity string                     `json:"max_severity,omitempty"`
	Port        []int                      `json:"port,omitempty"`
	Evidence    map[string]json.RawMessage `json:"evidence,omitempty"`

	evidenza []confronto
}

// confronto è una condizione su un campo delle evidenze.
type confronto struct {
	percorso string
	op       string
	valore   any
}

// Operatori ammessi sulle evidenze.
var operatori = map[string]bool{
	"exists": true, "eq": true, "ne": true, "gt": true, "gte": true, "lt": true, "lte": true,
	"glob": true, "in": true, "truthy": true,
}

// Regola è una regola di correlazione.
type Regola struct {
	Name       string       `json:"name"`
	Title      string       `json:"title"`
	Detail     string       `json:"detail,omitempty"`
	Scope      string       `json:"scope"`
	All        []Condizione `json:"all,omitempty"`
	Any        []Condizione `json:"any,omitempty"`
	None       []Condizione `json:"none,omitempty"`
	MinKinds   int          `json:"min_kinds,omitempty"`
	MinAssets  int          `json:"min_assets,omitempty"`
	MinMembers int          `json:"min_members,omitempty"`
	Severity   string       `json:"severity,omitempty"`
	Raise      int          `json:"raise,omitempty"`
	References []string     `json:"references,omitempty"`

	gravita plugincontract.Severity
}

// Gli ambiti raggruppano i finding prima di applicare le condizioni.
const (
	ambitoAsset = "asset" // stesso host
	ambitoPorta = "port"  // stesso host e stessa porta
	ambitoCVE   = "cve"   // stessa CVE, su qualunque asset
	// ambitoSegreto: stessa impronta secretmask (evidence.hash) di un
	// js-secret o code-secret, su qualunque asset: lo stesso segreto nel
	// bundle pubblico e nel repository.
	ambitoSegreto = "secret"
)
