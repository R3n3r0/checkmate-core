package plugins

import (
	"encoding/json"
	"fmt"

	"go-va-continous-scanner/logger"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/pluginhost"
)

// installOpts raccoglie i parametri di installazione, inclusa la policy di firma.
type installOpts struct {
	runtime          pluginhost.Runtime
	trust            model.PluginTrust
	signatureB64     string
	requireSignature bool   // se true, il binario deve avere una firma fidata valida
	rootFS           string // nome del rootfs con le dipendenze di sistema (vuoto = nessuno)

	// checked è l'esito della verifica già fatta dal chiamante sugli stessi
	// byte poi scritti su disco (upload). Se nil, install verifica il file.
	checked *binaryCheck
	// storageObject è l'oggetto nel file service da cui viene il binario
	// (install-repo): serve a rimuoverlo alla disinstallazione.
	storageObject string
}

// binaryCheck è l'esito della verifica di un binario: checksum e firma
// calcolati sugli stessi byte.
type binaryCheck struct {
	checksum    string
	signerKeyID string
	signed      bool
}

// enforceTrust applica la regola runtime/trust. Ritorna errore se la
// combinazione non è ammessa.
func enforceTrust(rt pluginhost.Runtime, trust model.PluginTrust) error {
	if rt == pluginhost.RuntimeSo && trust != model.TrustTrusted {
		return fmt.Errorf("un plugin .so gira in-process e richiede trust=trusted; usa il runtime subprocess per plugin non fidati")
	}
	if trust != model.TrustTrusted && trust != model.TrustUntrusted {
		return fmt.Errorf("trust non valido: %q (usa trusted|untrusted)", trust)
	}
	return nil
}

// InstallFromPath installa un plugin già presente su disco (percorso locale,
// controllato dall'operatore). Non richiede firma: chi può scrivere sul disco
// del server ha già accesso. È il percorso usato dal seed di sviluppo.
func (s *Service) InstallFromPath(path string, rt pluginhost.Runtime, trust model.PluginTrust) (*model.InstalledPlugin, error) {
	return s.install(path, installOpts{runtime: rt, trust: trust})
}

// install è il core condiviso dell'installazione, con applicazione della policy
// di firma secondo installOpts.
func (s *Service) install(path string, o installOpts) (*model.InstalledPlugin, error) {
	rt, trust := o.runtime, o.trust
	if err := enforceTrust(rt, trust); err != nil {
		return nil, err
	}

	chk := o.checked
	if chk == nil {
		c, err := s.checkFile(path, o)
		if err != nil {
			return nil, err
		}
		chk = &c
	}

	rootDir, err := s.rootDirFor(o.rootFS)
	if err != nil {
		return nil, err
	}

	runner, err := s.carica(path, rt, rootDir, nil, "")
	if err != nil {
		return nil, err
	}
	m := runner.Manifest()
	entryID := fmt.Sprintf("%s@%s", m.Name, rt)
	// Le capability che il plugin chiede: una che l'host non concede a
	// nessuno lo esclude subito; le altre restano da approvare, e intanto il
	// plugin gira senza (capabilities.go).
	richieste, err := capabilitiesRichieste(m.Name, m.Capabilities)
	if err != nil {
		_ = runner.Close()
		return nil, err
	}

	// Idempotenza: se già in registry, chiudi il runner appena aperto e ritorna
	// la riga esistente (se presente).
	if s.registry.Has(entryID) {
		_ = runner.Close()
		var existing model.InstalledPlugin
		if err := s.db.Where("entry_id = ?", entryID).First(&existing).Error; err == nil {
			return &existing, nil
		}
		return nil, nil
	}

	// Appena installato gira senza capability concesse. La modalità di rete via
	// netns è forzata dal tipo del plugin (modalitaNetns, §2.3): è una
	// concessione legata al checksum, e il runner è già partito in quella
	// modalità perché il load sopra, dietro PLUGIN_NETNS, risolve lo stesso
	// valore dal manifest. A flag spento è ininfluente.
	if _, err := s.registry.RegisterBinario(runner, pluginhost.Binario{Checksum: chk.checksum, NetnsMode: modalitaNetns(m)}); err != nil {
		_ = runner.Close()
		return nil, err
	}

	manifestJSON, _ := json.Marshal(m)

	rec := model.InstalledPlugin{
		EntryID:       entryID,
		Name:          m.Name,
		Version:       m.Version,
		Runtime:       string(rt),
		Trust:         trust,
		Path:          path,
		Checksum:      chk.checksum,
		APIVersion:    m.APIVersion,
		ManifestJSON:  string(manifestJSON),
		Enabled:       true,
		Signature:     o.signatureB64,
		SignerKeyID:   chk.signerKeyID,
		Signed:        chk.signed,
		RootFS:        o.rootFS,
		StorageObject: o.storageObject,
		// Una reinstallazione riparte senza capability concesse.
		CapabilitiesRequested: elencoJSON(richieste),
	}
	// Upsert per EntryID: se la riga esiste (plugin ri-registrato dopo un
	// riavvio, o disabilitato da LoadEnabled) aggiorna, altrimenti crea.
	var existing model.InstalledPlugin
	if err := s.db.Where("entry_id = ?", entryID).First(&existing).Error; err == nil {
		rec.ID = existing.ID
		rec.CreatedAt = existing.CreatedAt
		if err := s.db.Save(&rec).Error; err != nil {
			return nil, err
		}
		// Il binario precedente non è più di nessuno: senza questa pulizia
		// resterebbe per sempre nella install dir o nello storage.
		if existing.Path != rec.Path || existing.StorageObject != rec.StorageObject {
			s.removeStoredBinary(existing)
		}
	} else {
		if err := s.db.Create(&rec).Error; err != nil {
			return nil, err
		}
	}
	logger.LogInfo(fmt.Sprintf("plugin installato: %s (runtime=%s, trust=%s)", entryID, rt, trust))
	if len(richieste) > 0 {
		logger.LogInfo(fmt.Sprintf("plugin %s: chiede le capability %s, in attesa dell'approvazione di un amministratore (PUT /api/plugins/%s/capabilities)",
			entryID, elencoLeggibile(richieste), entryID))
	}
	return &rec, nil
}
