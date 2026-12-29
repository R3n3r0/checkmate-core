package settings

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
)

// Risolvi ritorna la configurazione che l'agente deve usare, chiave
// decifrata compresa.
//
// La precedenza è per blocco, non per campo: se dalla console è impostato un
// endpoint o una chiave, valgono endpoint e chiave della console (senza
// endpoint, api.openai.com; senza chiave, nessuna chiave: per un endpoint
// locale va bene). Solo altrimenti si usano OPENAI_BASE_URL e OPENAI_API_KEY
// dell'ambiente. Così la chiave dell'ambiente non parte mai verso un
// endpoint scelto dalla console, né viceversa. Il modello della console vale
// in entrambi i casi.
func (s *Store) Risolvi(_ context.Context) (Risolta, error) {
	return s.risolvi(true)
}

// InUso descrive la configurazione in uso senza decifrare la chiave.
func (s *Store) InUso() InUso {
	r, err := s.risolvi(false)
	out := InUso{Fonte: r.Fonte, BaseURL: r.BaseURL, Model: r.Model, APIKeySet: r.APIKey != ""}
	if err != nil {
		out.Errore = err.Error()
	}
	return out
}

// segnaposto sostituisce la chiave quando risolvi non la decifra.
const segnaposto = "(cifrata)"

func (s *Store) risolvi(decifra bool) (Risolta, error) {
	v, _, err := s.leggi()
	if err != nil {
		return Risolta{Fonte: FonteNessuna}, fmt.Errorf("lettura delle impostazioni LLM: %w", err)
	}
	chiave := func() (string, error) {
		if !decifra {
			return segnaposto, nil
		}
		return s.decifraChiave(v.APIKeyEnc)
	}
	return s.risolviValore(v, chiave)
}

func (s *Store) decifraChiave(enc string) (string, error) {
	k, err := s.cif.Decifra(enc, aadAPIKey)
	if err != nil {
		return "", fmt.Errorf("chiave API delle impostazioni: %w; reimpostala da Impostazioni → Modello LLM", err)
	}
	return k, nil
}

// Candidata ritorna la configurazione che Risolvi darebbe dopo aver salvato
// in, senza salvarla: serve a provare la connessione prima del
// salvataggio. api_key omessa vuol dire la chiave salvata.
func (s *Store) Candidata(in AggiornaLLM) (Risolta, error) {
	if err := in.Valida(); err != nil {
		return Risolta{}, err
	}
	salvato, _, err := s.leggi()
	if err != nil {
		return Risolta{Fonte: FonteNessuna}, fmt.Errorf("lettura delle impostazioni LLM: %w", err)
	}
	v := valoreLLM{BaseURL: in.BaseURL, Model: in.Model, AllowHTTP: in.AllowHTTP, APIKeyEnc: salvato.APIKeyEnc}
	chiave := func() (string, error) { return s.decifraChiave(salvato.APIKeyEnc) }
	if in.APIKey != nil {
		// Un marcatore qualunque: la chiave vera la dà chiave().
		v.APIKeyEnc = ""
		if *in.APIKey != "" {
			v.APIKeyEnc = "nuova"
		}
		k := *in.APIKey
		chiave = func() (string, error) { return k, nil }
	}
	return s.risolviValore(v, chiave)
}

// risolviValore applica la precedenza a un valore salvato (o candidato).
// chiave dà la chiave API della console, se v ne ha una.
func (s *Store) risolviValore(v valoreLLM, chiave func() (string, error)) (Risolta, error) {
	r := Risolta{Model: v.Model}
	if r.Model == "" {
		r.Model = DefaultModello
	}
	if v.BaseURL != "" || v.APIKeyEnc != "" {
		r.Fonte, r.BaseURL, r.AllowHTTP = FonteUI, v.BaseURL, v.AllowHTTP
		if r.BaseURL == "" {
			r.BaseURL = DefaultBaseURL
		}
		if v.APIKeyEnc != "" {
			k, err := chiave()
			if err != nil {
				return r, err
			}
			r.APIKey = k
		}
	} else {
		amb, err := s.risolviAmbiente()
		amb.Model = r.Model
		return amb, err
	}
	u, err := ValidaBaseURL(r.BaseURL, r.AllowHTTP)
	if err != nil {
		return r, err
	}
	r.BaseURL = u
	if r.APIKey == "" && r.BaseURL == DefaultBaseURL {
		return r, errors.New("manca la chiave API per api.openai.com: impostala dalla console (Impostazioni → Modello LLM) o con OPENAI_API_KEY")
	}
	return r, nil
}

// DaAmbiente risolve la configurazione dalle sole variabili d'ambiente: è il
// default dell'agente quando non ha uno Store (test, strumenti).
func DaAmbiente(_ context.Context) (Risolta, error) {
	s := &Store{env: os.Getenv}
	return s.risolviAmbiente()
}

// risolviAmbiente legge OPENAI_BASE_URL e OPENAI_API_KEY. L'ambiente lo
// sceglie l'operatore della macchina: http vale come con allow_http (solo
// loopback e reti private).
func (s *Store) risolviAmbiente() (Risolta, error) {
	base, key := strings.TrimSpace(s.env("OPENAI_BASE_URL")), strings.TrimSpace(s.env("OPENAI_API_KEY"))
	r := Risolta{Model: DefaultModello, Fonte: FonteAmbiente, BaseURL: base, APIKey: key, AllowHTTP: true}
	if base == "" && key == "" {
		r.Fonte = FonteNessuna
		return r, errors.New("nessun modello LLM configurato: impostalo dalla console (Impostazioni → Modello LLM) oppure con OPENAI_API_KEY (o OPENAI_BASE_URL) nell'ambiente dell'host")
	}
	if r.BaseURL == "" {
		r.BaseURL = DefaultBaseURL
	}
	u, err := ValidaBaseURL(r.BaseURL, true)
	if err != nil {
		return r, fmt.Errorf("OPENAI_BASE_URL: %w", err)
	}
	r.BaseURL = u
	if r.APIKey == "" && r.BaseURL == DefaultBaseURL {
		return r, errors.New("manca la chiave API per api.openai.com: impostala dalla console (Impostazioni → Modello LLM) o con OPENAI_API_KEY")
	}
	return r, nil
}
