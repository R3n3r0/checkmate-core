package assetmetasync

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"go-va-continous-scanner/model"
)

// Config è la config del nodo.
type Config struct {
	Fields           []string          `json:"fields"`
	HostField        string            `json:"host_field"`
	OwnerField       string            `json:"owner_field"`
	TagsField        string            `json:"tags_field"`
	CriticalityField string            `json:"criticality_field"`
	CriticalityMap   map[string]string `json:"criticality_map"`
	TagsMode         string            `json:"tags_mode"`
	ClearEmpty       bool              `json:"clear_empty"`
	CreateMissing    *bool             `json:"create_missing"`
	// Confirm: la sorgente è un inventario (una CMDB), i suoi host diventano
	// confermati e i trigger sugli asset li scansionano. Senza, gli host
	// nuovi restano da confermare in console.
	Confirm    bool `json:"confirm"`
	DryRun     bool `json:"dry_run"`
	MaxRows    int  `json:"max_rows"`
	MaxChanges int  `json:"max_changes"`
}

// impostazioni è la config validata, con i default applicati.
type impostazioni struct {
	campi       map[string]bool
	host        []string // percorsi da provare, nell'ordine
	owner       string
	tags        string
	crit        string
	mappa       map[string]string
	sostituisci bool
	cancella    bool
	crea        bool
	conferma    bool
	prova       bool
	maxRighe    int
	maxCambi    int
}

// reCampo è la forma di un nome di campo, con il punto per i campi annidati.
var reCampo = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,99}$`)

func campoValido(nome, valore, def string) (string, error) {
	v := strings.TrimSpace(valore)
	if v == "" {
		return def, nil
	}
	if !reCampo.MatchString(v) || strings.Contains(v, "..") || strings.HasSuffix(v, ".") {
		return "", fmt.Errorf("%s %q non valido: lettere, cifre, _ . -, al massimo 100 caratteri", nome, troncato(v, 40))
	}
	return v, nil
}

// parseConfig decodifica e valida la config, rifiutando i campi sconosciuti.
func parseConfig(raw json.RawMessage) (impostazioni, error) {
	var c Config
	imp := impostazioni{campi: map[string]bool{}, mappa: map[string]string{}}
	if t := bytes.TrimSpace(raw); len(t) > 0 && string(t) != "null" {
		dec := json.NewDecoder(bytes.NewReader(t))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&c); err != nil {
			return imp, fmt.Errorf("config non valida: %w", err)
		}
	}
	if len(c.Fields) == 0 {
		return imp, fmt.Errorf("fields è obbligatorio: elenca i campi da scrivere (owner, tags, criticality)")
	}
	for _, f := range c.Fields {
		switch f = strings.ToLower(strings.TrimSpace(f)); f {
		case CampoOwner, CampoTags, CampoCriticality:
			imp.campi[f] = true
		default:
			return imp, fmt.Errorf("fields: %q non è un campo scrivibile (owner, tags, criticality)", troncato(f, 30))
		}
	}
	var err error
	if c.HostField = strings.TrimSpace(c.HostField); c.HostField == "" {
		imp.host = []string{"host", "asset", "ip"}
	} else {
		h, err := campoValido("host_field", c.HostField, "")
		if err != nil {
			return imp, err
		}
		imp.host = []string{h}
	}
	if imp.owner, err = campoValido("owner_field", c.OwnerField, CampoOwner); err != nil {
		return imp, err
	}
	if imp.tags, err = campoValido("tags_field", c.TagsField, CampoTags); err != nil {
		return imp, err
	}
	if imp.crit, err = campoValido("criticality_field", c.CriticalityField, CampoCriticality); err != nil {
		return imp, err
	}
	if len(c.CriticalityMap) > maxMappa {
		return imp, fmt.Errorf("criticality_map: al massimo %d voci", maxMappa)
	}
	for k, v := range c.CriticalityMap {
		k = strings.ToLower(strings.TrimSpace(k))
		v = strings.ToLower(strings.TrimSpace(v))
		if k == "" || len(k) > 100 {
			return imp, fmt.Errorf("criticality_map: valore della sorgente vuoto o troppo lungo")
		}
		if model.CriticalityRankOf(v) < 0 {
			return imp, fmt.Errorf("criticality_map[%q]: %q non è una criticità (low, medium, high, critical o vuota)", troncato(k, 30), troncato(v, 30))
		}
		imp.mappa[k] = v
	}
	switch strings.ToLower(strings.TrimSpace(c.TagsMode)) {
	case "", "merge":
	case "replace":
		imp.sostituisci = true
	default:
		return imp, fmt.Errorf("tags_mode %q non valido (merge o replace)", troncato(c.TagsMode, 30))
	}
	imp.cancella = c.ClearEmpty
	imp.crea = c.CreateMissing == nil || *c.CreateMissing
	imp.conferma = c.Confirm
	imp.prova = c.DryRun
	switch {
	case c.MaxRows == 0:
		imp.maxRighe = DefaultMaxRows
	case c.MaxRows < 1 || c.MaxRows > MaxRows:
		return imp, fmt.Errorf("max_rows %d fuori scala (1-%d)", c.MaxRows, MaxRows)
	default:
		imp.maxRighe = c.MaxRows
	}
	switch {
	case c.MaxChanges == 0:
		imp.maxCambi = DefaultMaxChanges
	case c.MaxChanges < 1 || c.MaxChanges > MaxChanges:
		return imp, fmt.Errorf("max_changes %d fuori scala (1-%d)", c.MaxChanges, MaxChanges)
	default:
		imp.maxCambi = c.MaxChanges
	}
	return imp, nil
}
