// Package settings contiene le impostazioni del server modificabili dalla
// console (tabella settings, una riga per chiave). Per ora una sola: il
// modello LLM del nodo agente (endpoint OpenAI o compatibile, modello di
// default, chiave API cifrata con AES-256-GCM).
//
// Le scrive solo l'amministratore (middleware.AdminOnly); la chiave API non
// esce mai dall'API, nemmeno in parte oltre le ultime quattro cifre.
package settings

import (
	"encoding/json"
	"fmt"
	"os"
	"time"

	"go-va-continous-scanner/model"

	"gorm.io/gorm"
)

// Default dell'endpoint e del modello, gli stessi di llm-router.
const (
	DefaultBaseURL = "https://api.openai.com/v1"
	DefaultModello = "gpt-4o-mini"
)

// Limiti dei campi.
const (
	maxBaseURL = 2048
	maxModello = 200
	maxAPIKey  = 4096
	// minPerHint: sotto questa lunghezza le ultime quattro cifre direbbero
	// troppo della chiave, e l'hint resta vuoto.
	minPerHint = 12
)

const (
	chiaveLLM = "llm"
	// aadAPIKey lega la chiave cifrata a questa impostazione.
	aadAPIKey = "checkmate/settings/llm.api_key"
)

// Fonti della configurazione in uso.
const (
	FonteUI       = "ui"
	FonteAmbiente = "env"
	FonteNessuna  = "none"
)

// valoreLLM è il JSON salvato nella riga "llm".
type valoreLLM struct {
	BaseURL    string `json:"base_url,omitempty"`
	Model      string `json:"model,omitempty"`
	AllowHTTP  bool   `json:"allow_http,omitempty"`
	APIKeyEnc  string `json:"api_key_enc,omitempty"`
	APIKeyHint string `json:"api_key_hint,omitempty"`
}

// LLM è l'impostazione come la vede la console: mai la chiave.
type LLM struct {
	BaseURL    string     `json:"base_url"`
	Model      string     `json:"model"`
	AllowHTTP  bool       `json:"allow_http"`
	APIKeySet  bool       `json:"api_key_set"`
	APIKeyHint string     `json:"api_key_hint"`
	UpdatedAt  *time.Time `json:"updated_at"`
	UpdatedBy  string     `json:"updated_by"`
}

// AggiornaLLM è il body di PUT /api/settings/llm. APIKey nil lascia la
// chiave salvata, "" la cancella.
type AggiornaLLM struct {
	BaseURL   string  `json:"base_url"`
	Model     string  `json:"model"`
	AllowHTTP bool    `json:"allow_http"`
	APIKey    *string `json:"api_key"`
}

// Risolta è la configurazione che l'agente usa davvero, chiave compresa.
// Non va mai serializzata verso un client.
type Risolta struct {
	BaseURL   string
	APIKey    string `json:"-"`
	Model     string
	AllowHTTP bool
	Fonte     string
}

// InUso è la configurazione in uso come la vede la console.
type InUso struct {
	Fonte     string `json:"source"`
	BaseURL   string `json:"base_url"`
	Model     string `json:"model"`
	APIKeySet bool   `json:"api_key_set"`
	Errore    string `json:"error,omitempty"`
}

// Store legge e scrive le impostazioni.
type Store struct {
	db  *gorm.DB
	cif *Cifratore
	// env legge l'ambiente dell'host; i test lo sostituiscono.
	env func(string) string
}

// NuovoStore crea lo store sopra la tabella settings.
func NuovoStore(db *gorm.DB, cif *Cifratore) *Store {
	return &Store{db: db, cif: cif, env: os.Getenv}
}

// Cifratore ritorna il cifratore dello store.
func (s *Store) Cifratore() *Cifratore { return s.cif }

func (s *Store) leggi() (valoreLLM, *model.Setting, error) {
	var row model.Setting
	err := s.db.Where("name = ?", chiaveLLM).Limit(1).Find(&row).Error
	if err != nil {
		return valoreLLM{}, nil, err
	}
	if row.Name == "" {
		return valoreLLM{}, nil, nil
	}
	var v valoreLLM
	if err := json.Unmarshal([]byte(row.Value), &v); err != nil {
		return valoreLLM{}, nil, fmt.Errorf("impostazione llm illeggibile: %w", err)
	}
	return v, &row, nil
}

// LLM ritorna l'impostazione salvata (vuota se non c'è).
func (s *Store) LLM() (LLM, error) {
	v, row, err := s.leggi()
	if err != nil {
		return LLM{}, err
	}
	out := LLM{BaseURL: v.BaseURL, Model: v.Model, AllowHTTP: v.AllowHTTP, APIKeySet: v.APIKeyEnc != "", APIKeyHint: v.APIKeyHint}
	if row != nil {
		t := row.UpdatedAt
		out.UpdatedAt, out.UpdatedBy = &t, row.UpdatedBy
	}
	return out, nil
}

// AggiornaLLM salva l'impostazione. actor è chi la cambia, per updated_by.
func (s *Store) AggiornaLLM(in AggiornaLLM, actor string) (LLM, error) {
	if err := in.Valida(); err != nil {
		return LLM{}, err
	}
	err := s.db.Transaction(func(tx *gorm.DB) error {
		ts := &Store{db: tx, cif: s.cif, env: s.env}
		v, _, err := ts.leggi()
		if err != nil {
			return err
		}
		nuovo := valoreLLM{BaseURL: in.BaseURL, Model: in.Model, AllowHTTP: in.AllowHTTP, APIKeyEnc: v.APIKeyEnc, APIKeyHint: v.APIKeyHint}
		if in.APIKey != nil {
			nuovo.APIKeyEnc, nuovo.APIKeyHint = "", ""
			if *in.APIKey != "" {
				enc, err := s.cif.Cifra(*in.APIKey, aadAPIKey)
				if err != nil {
					return fmt.Errorf("cifratura della chiave API: %w", err)
				}
				nuovo.APIKeyEnc, nuovo.APIKeyHint = enc, Hint(*in.APIKey)
			}
		}
		b, err := json.Marshal(nuovo)
		if err != nil {
			return err
		}
		row := model.Setting{Name: chiaveLLM, Value: string(b), UpdatedBy: actor, UpdatedAt: time.Now().UTC()}
		return tx.Save(&row).Error
	})
	if err != nil {
		return LLM{}, err
	}
	return s.LLM()
}

// Hint sono le ultime quattro cifre della chiave, vuoto per chiavi corte.
func Hint(key string) string {
	if len(key) < minPerHint {
		return ""
	}
	return key[len(key)-4:]
}
