package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"time"

	"go-va-continous-scanner/plugincontract"
)

const (
	azioneSopprimi = "suppress"
	azioneGravita  = "set_severity"
	azioneTag      = "tag"

	maxRegole    = 500
	maxPattern   = 30
	maxTag       = 10
	maxLungTesto = 500
	formatoData  = "2006-01-02"
)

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

// Criterio dice a quali finding si applica una regola. I campi presenti
// devono valere tutti; kind, key e asset sono glob ("*", "?") senza
// distinzione di maiuscole, asset si confronta anche con l'host dell'URL.
type Criterio struct {
	Kind        Lista  `json:"kind,omitempty"`
	Key         Lista  `json:"key,omitempty"`
	Asset       Lista  `json:"asset,omitempty"`
	Severity    Lista  `json:"severity,omitempty"`
	MinSeverity string `json:"min_severity,omitempty"`
	MaxSeverity string `json:"max_severity,omitempty"`
}

// Regola è una regola di soppressione o di rischio accettato.
type Regola struct {
	Match    Criterio `json:"match"`
	Action   string   `json:"action"`
	Severity string   `json:"severity,omitempty"`
	Tags     []string `json:"tags,omitempty"`
	Reason   string   `json:"reason"`
	Expires  string   `json:"expires,omitempty"`
	Owner    string   `json:"owner,omitempty"`

	indice  int
	scade   time.Time // zero = senza scadenza
	gravita plugincontract.Severity
}
