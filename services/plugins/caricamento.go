package plugins

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"go-va-continous-scanner/logger"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/pluginhost"
)

// LoadEnabled ricarica nel registry tutti i plugin abilitati e persistiti.
// Best-effort: un plugin che non carica viene loggato e saltato. Ritorna il
// numero caricato.
//
// Ogni binario viene riverificato (verifyStored) prima di essere eseguito. Se
// non corrisponde il plugin viene disabilitato nel DB, non solo saltato: la
// decisione resta visibile (enabled=false) e il binario manomesso non torna
// in esecuzione da solo al riavvio successivo, per esempio se chi l'ha
// alterato ripristina il file solo quando serve. Per riabilitarlo basta
// reinstallarlo. Un errore di lettura invece (file mancante, mount non
// ancora pronto) può essere transitorio e lascia il plugin abilitato.
func (s *Service) LoadEnabled() int {
	var recs []model.InstalledPlugin
	if err := s.db.Where("enabled = ?", true).Find(&recs).Error; err != nil {
		logger.LogErrorWithLine(err, "lettura plugin installati")
		return 0
	}
	loaded := 0
	for _, rec := range recs {
		if s.registry.Has(rec.EntryID) {
			continue
		}
		if err := s.verifyStored(rec); err != nil {
			if errors.Is(err, errIntegrity) {
				logger.LogErrorWithLine(err, fmt.Sprintf("SICUREZZA: plugin %q (%s) NON caricato e disabilitato: il binario non è quello installato", rec.EntryID, rec.Path))
				if dbErr := s.db.Model(&model.InstalledPlugin{}).Where("id = ?", rec.ID).Update("enabled", false).Error; dbErr != nil {
					logger.LogErrorWithLine(dbErr, fmt.Sprintf("disabilitazione plugin %q", rec.EntryID))
				}
			} else {
				logger.LogErrorWithLine(err, fmt.Sprintf("verifica plugin installato %q", rec.EntryID))
			}
			continue
		}
		rootDir, err := s.rootDirFor(rec.RootFS)
		if err != nil {
			logger.LogErrorWithLine(err, fmt.Sprintf("rootfs del plugin %q", rec.EntryID))
			continue
		}
		caps := concesse(rec)
		override := overrideDaRecord(rec)
		runner, err := s.carica(rec.Path, pluginhost.Runtime(rec.Runtime), rootDir, caps, override)
		if err != nil {
			logger.LogErrorWithLine(err, fmt.Sprintf("caricamento plugin installato %q", rec.EntryID))
			continue
		}
		if _, err := s.registry.RegisterBinario(runner, pluginhost.Binario{Checksum: rec.Checksum, Capabilities: caps, NetnsMode: override}); err != nil {
			_ = runner.Close()
			continue
		}
		loaded++
	}
	return loaded
}

// SeedFromDir installa (idempotente) i plugin trovati in dir, utile in sviluppo
// per registrare gli esempi di plugins/bin. I .so sono considerati trusted, gli
// eseguibili subprocess untrusted.
//
// Un plugin che dichiara dipendenze di sistema (Manifest.Requires) ha bisogno
// del proprio rootfs anche qui: se sotto depsDir esiste una directory con lo
// stesso nome del binario, gliela si assegna. Senza, un nmap-scan preparato con
// `make rootfs NAME=nmap-scan CMDS=nmap` verrebbe rifiutato al caricamento e in
// sviluppo bisognerebbe passare ogni volta dall'API di installazione.
func (s *Service) SeedFromDir(dir string) int {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0
	}
	seeded := 0
	for _, de := range entries {
		if de.IsDir() {
			continue
		}
		path := filepath.Join(dir, de.Name())
		var rt pluginhost.Runtime
		var trust model.PluginTrust
		rootFS := ""
		if filepath.Ext(de.Name()) == ".so" {
			rt, trust = pluginhost.RuntimeSo, model.TrustTrusted
		} else if filepath.Ext(de.Name()) == ".wasm" {
			// wasm: sandbox a memoria lineare senza WASI, nessun effetto.
			// Non fidato (terze parti) ma sicuro per costruzione: niente rootfs.
			rt, trust = pluginhost.RuntimeWasm, model.TrustUntrusted
		} else {
			info, err := de.Info()
			if err != nil || info.Mode()&0o111 == 0 {
				continue
			}
			rt, trust = pluginhost.RuntimeSubprocess, model.TrustUntrusted
			if s.depsDir != "" && pluginhost.RootDirFor(s.depsDir, de.Name()) != "" {
				rootFS = de.Name()
			}
		}
		if _, err := s.install(path, installOpts{runtime: rt, trust: trust, rootFS: rootFS}); err != nil {
			logger.LogErrorWithLine(err, fmt.Sprintf("seed plugin %q", path))
			continue
		}
		seeded++
	}
	return seeded
}
