package plugins

// Capability Linux per singolo plugin (pluginhost/capability.go).
//
// Il manifest le dichiara, l'amministratore le concede: all'installazione il
// servizio registra quelle che il plugin chiede, rifiuta il plugin se ne
// chiede una che l'host non concede a nessuno, e lo carica senza. Con
// ConcediCapabilities (PUT /api/plugins/:id/capabilities, solo admin)
// l'amministratore sceglie quali dare: il plugin si ricarica con quelle, e
// da lì a ogni avvio (LoadEnabled). La concessione è legata al checksum del
// binario: un binario diverso riparte senza, e va riapprovato.

import (
	"fmt"
	"strings"
	"time"

	"go-va-continous-scanner/logger"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/pluginhost"
)

// StatoCapabilities è ciò che la console mostra delle capability di un
// plugin installato.
type StatoCapabilities struct {
	EntryID   string     `json:"entry_id"`
	Requested []string   `json:"requested"`
	Granted   []string   `json:"granted"`
	GrantedBy string     `json:"granted_by,omitempty"`
	GrantedAt *time.Time `json:"granted_at,omitempty"`
	// Grantable dice se al plugin si possono concedere capability (runtime
	// subprocess con un rootfs); se no, Reason spiega perché.
	Grantable bool   `json:"grantable"`
	Reason    string `json:"reason,omitempty"`
	// Allowed sono le capability che l'host concede a un plugin.
	Allowed []string `json:"allowed"`
}

func statoDi(rec model.InstalledPlugin) StatoCapabilities {
	st := StatoCapabilities{
		EntryID: rec.EntryID, Requested: elencoDa(rec.CapabilitiesRequested), Granted: concesse(rec),
		GrantedBy: rec.CapabilitiesGrantedBy, GrantedAt: rec.CapabilitiesGrantedAt,
		Allowed: pluginhost.CapabilitaConcedibili(),
	}
	if st.Requested == nil {
		st.Requested = []string{}
	}
	if st.Granted == nil {
		st.Granted = []string{}
	}
	switch {
	case rec.Runtime != string(pluginhost.RuntimeSubprocess):
		st.Reason = "le capability si concedono solo ai plugin subprocess"
	case rec.RootFS == "":
		st.Reason = "le capability si concedono solo a un plugin installato con un rootfs"
	default:
		st.Grantable = true
	}
	return st
}

func (s *Service) installato(entryID string) (model.InstalledPlugin, error) {
	var rec model.InstalledPlugin
	if err := s.db.Where("entry_id = ?", entryID).First(&rec).Error; err != nil {
		return rec, fmt.Errorf("%w: %q", ErrPluginNonTrovato, entryID)
	}
	return rec, nil
}

// Capabilities ritorna lo stato delle capability di un plugin installato.
func (s *Service) Capabilities(entryID string) (StatoCapabilities, error) {
	rec, err := s.installato(entryID)
	if err != nil {
		return StatoCapabilities{}, err
	}
	return statoDi(rec), nil
}

// ConcediCapabilities concede al plugin le capability indicate (vuoto =
// revoca) e lo ricarica con quelle. da è chi concede, per l'audit. Il
// plugin nuovo si avvia prima di togliere il vecchio: se non parte, resta
// quello di prima e la concessione non si salva.
func (s *Service) ConcediCapabilities(entryID string, granted []string, da string) (StatoCapabilities, error) {
	rec, err := s.installato(entryID)
	if err != nil {
		return StatoCapabilities{}, err
	}
	st := statoDi(rec)
	norm, err := pluginhost.NormalizzaCapabilities(granted)
	if err != nil {
		return st, fmt.Errorf("%w: %v", ErrCapability, err)
	}
	if len(norm) > 0 && !st.Grantable {
		return st, fmt.Errorf("%w: %s", ErrCapability, st.Reason)
	}
	for _, c := range norm {
		trovata := false
		for _, r := range st.Requested {
			trovata = trovata || r == c
		}
		if !trovata {
			return st, fmt.Errorf("%w: il plugin non dichiara %s nel manifest (chiede: %s)", ErrCapability, c, elencoLeggibile(st.Requested))
		}
	}
	if !rec.Enabled {
		return st, fmt.Errorf("%w: il plugin è disabilitato: reinstallalo prima di concedergli capability", ErrCapability)
	}
	if err := s.verifyStored(rec); err != nil {
		return st, fmt.Errorf("%w: il binario non è quello installato: %v", ErrCapability, err)
	}
	rootDir, err := s.rootDirFor(rec.RootFS)
	if err != nil {
		return st, fmt.Errorf("%w: %v", ErrCapability, err)
	}

	override := overrideDaRecord(rec)
	runner, err := s.carica(rec.Path, pluginhost.Runtime(rec.Runtime), rootDir, norm, override)
	if err != nil {
		return st, fmt.Errorf("%w: il plugin non parte con le capability concesse: %v", ErrCapability, err)
	}
	ora := time.Now().UTC()
	agg := map[string]any{
		"capabilities_granted": elencoJSON(norm), "capabilities_granted_by": da,
		"capabilities_granted_at": &ora, "capabilities_checksum": rec.Checksum,
	}
	if len(norm) == 0 {
		agg["capabilities_granted_at"] = nil
		agg["capabilities_checksum"] = ""
	}
	if err := s.db.Model(&model.InstalledPlugin{}).Where("id = ?", rec.ID).Updates(agg).Error; err != nil {
		_ = runner.Close()
		return st, err
	}
	s.registry.Unregister(entryID)
	if _, err := s.registry.RegisterBinario(runner, pluginhost.Binario{Checksum: rec.Checksum, Capabilities: norm, NetnsMode: override}); err != nil {
		_ = runner.Close()
		return st, err
	}
	logger.LogInfo(fmt.Sprintf("plugin %s: capability concesse %s da %s", entryID, elencoLeggibile(norm), da))
	rec, err = s.installato(entryID)
	if err != nil {
		return st, err
	}
	return statoDi(rec), nil
}

func elencoLeggibile(xs []string) string {
	if len(xs) == 0 {
		return "nessuna"
	}
	return strings.Join(xs, ", ")
}
