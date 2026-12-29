package plugins

import (
	"encoding/json"
	"errors"
	"fmt"

	"go-va-continous-scanner/logger"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/pluginhost"
)

// ErrCapability è l'errore di una concessione non valida (400).
var ErrCapability = errors.New("concessione delle capability non valida")

// ErrPluginNonTrovato: nessun plugin installato con quell'ID (404).
var ErrPluginNonTrovato = errors.New("plugin non trovato")

func elencoJSON(xs []string) string {
	if len(xs) == 0 {
		return ""
	}
	b, _ := json.Marshal(xs)
	return string(b)
}

func elencoDa(s string) []string {
	if s == "" {
		return nil
	}
	var out []string
	if json.Unmarshal([]byte(s), &out) != nil {
		return nil
	}
	return out
}

// capabilitiesRichieste normalizza quelle del manifest; errore se ne chiede
// una che non si concede.
func capabilitiesRichieste(nome string, caps []string) ([]string, error) {
	norm, err := pluginhost.NormalizzaCapabilities(caps)
	if err != nil {
		return nil, fmt.Errorf("il plugin %q non si installa: %w", nome, err)
	}
	return norm, nil
}

// concesse ritorna le capability concesse a rec che valgono ancora: per lo
// stesso binario, fra quelle che il manifest chiede e fra le concedibili.
// Una concessione che non vale più si ignora, con un avviso nel log.
func concesse(rec model.InstalledPlugin) []string {
	granted := elencoDa(rec.CapabilitiesGranted)
	if len(granted) == 0 {
		return nil
	}
	if rec.CapabilitiesChecksum == "" || rec.CapabilitiesChecksum != rec.Checksum {
		logger.LogInfo(fmt.Sprintf("plugin %q: capability concesse a un binario diverso, ignorate: vanno riapprovate", rec.EntryID))
		return nil
	}
	norm, err := pluginhost.NormalizzaCapabilities(granted)
	if err != nil {
		logger.LogErrorWithLine(err, fmt.Sprintf("plugin %q: capability concesse non valide, ignorate", rec.EntryID))
		return nil
	}
	richieste := elencoDa(rec.CapabilitiesRequested)
	out := make([]string, 0, len(norm))
	for _, c := range norm {
		for _, r := range richieste {
			if r == c {
				out = append(out, c)
				break
			}
		}
	}
	return out
}
