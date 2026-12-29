package plugins

import (
	"encoding/json"

	"go-va-continous-scanner/model"
	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/pluginhost"
)

// modalitaNetns risolve la concessione per-plugin della modalità di rete via
// netns (pluginhost.Binario.NetnsMode) dal TIPO del plugin, a prescindere
// dall'euristica RawNetwork lasciata al loader
// (docs/DESIGN-AUDIT-PRODOTTO.md §2.3):
//
//   - scanner raw (Manifest.RawNetwork: nmap-scan, lan-discovery...) → "ambito"
//     (netns con connettività reale ristretta dalle regole nft agli ambiti
//     autorizzati, con CAP_NET_RAW legata al checksum);
//   - tutti gli altri (browser, scanner HTTP in Go, agentici) → "proxy" (netns
//     loopback-only, l'unica uscita è il proxy netguard, fail-closed per
//     QUIC/UDP/WebRTC).
//
// È la stessa classificazione dell'euristica, ma resa ESPLICITA e di proprietà
// del servizio: diventa una concessione legata al checksum come le capability
// (chi costruisce il Binario la fissa, pluginhost.RisolviNetnsMode la applica),
// invece di restare implicita nel loader. In particolare "proxy" impone il
// confinamento massimo anche se un domani un plugin non-raw dichiarasse
// RawNetwork.
//
// A flag PLUGIN_NETNS spento l'override non viene mai consultato (carica non usa
// il loader netns) e non cambia nulla.
//
// Nota: il valore memorizzato in Binario.NetnsMode è di fatto audit/metadato.
// L'enforcement a runtime passa dall'override che carica() consegna a
// LoadRunnerConNetns/RisolviNetnsMode, derivato dallo stesso modalitaNetns:
// unica fonte di verità, nessun doppio canale che possa divergere.
func modalitaNetns(m plugincontract.Manifest) string {
	if m.RawNetwork {
		return pluginhost.NetnsOverrideAmbito
	}
	return pluginhost.NetnsOverrideProxy
}

// overrideDaRecord risolve l'override dal manifest persistito del plugin
// (model.InstalledPlugin.ManifestJSON). Se il manifest non si rilegge l'override
// resta "" e il loader ricade sull'euristica RawNetwork del probe: un
// comportamento sicuro, identico a prima.
func overrideDaRecord(rec model.InstalledPlugin) string {
	var m plugincontract.Manifest
	if rec.ManifestJSON == "" || json.Unmarshal([]byte(rec.ManifestJSON), &m) != nil {
		return ""
	}
	return modalitaNetns(m)
}

// CapLoader carica un runner con le capability concesse. Come Loader, è
// iniettabile per i test.
type CapLoader func(path string, rt pluginhost.Runtime, rootDir string, caps []string) (pluginhost.Runner, error)

// NetnsLoader carica un runner con le capability e la concessione di modalità
// di rete via netns (override). È il loader usato quando il flag PLUGIN_NETNS è
// acceso (netns.go); iniettabile per i test.
type NetnsLoader func(path string, rt pluginhost.Runtime, rootDir string, caps []string, override string) (pluginhost.Runner, error)

// WithCapLoader sostituisce il loader con capability (usato nei test).
func (s *Service) WithCapLoader(l CapLoader) *Service {
	s.loadCaps = l
	return s
}

// WithNetnsLoader sostituisce il loader con netns (usato nei test).
func (s *Service) WithNetnsLoader(l NetnsLoader) *Service {
	s.loadNetns = l
	return s
}

// carica avvia il plugin, con le capability se ce ne sono. override è la
// concessione per-plugin della modalità di rete via netns ("" automatico).
//
// Dietro il flag PLUGIN_NETNS il caricamento passa dal loader con netns, che
// legge il manifest e dà al plugin il network namespace dedicato (netns.go). A
// flag spento — il default — il percorso è quello di sempre (s.load /
// s.loadCaps), identico a oggi.
func (s *Service) carica(path string, rt pluginhost.Runtime, rootDir string, caps []string, override string) (pluginhost.Runner, error) {
	if pluginhost.NetnsGlobaleAttivo() && s.loadNetns != nil {
		return s.loadNetns(path, rt, rootDir, caps, override)
	}
	if len(caps) == 0 {
		return s.load(path, rt, rootDir)
	}
	return s.loadCaps(path, rt, rootDir, caps)
}
