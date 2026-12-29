package plugins

import (
	"fmt"
	"os"
	"path/filepath"

	"go-va-continous-scanner/logger"
	"go-va-continous-scanner/model"
)

// Uninstall rimuove il plugin dal registry, dal database e il suo binario se
// è gestito dallo scanner (install dir o storage di install-repo).
func (s *Service) Uninstall(entryID string) error {
	s.registry.Unregister(entryID)

	var rec model.InstalledPlugin
	if err := s.db.Where("entry_id = ?", entryID).First(&rec).Error; err != nil {
		return fmt.Errorf("plugin %q non trovato", entryID)
	}
	// Cancellazione definitiva: EntryID ha un indice univoco, quindi una riga
	// soft-deleted resterebbe a occupare il nome e impedirebbe per sempre di
	// reinstallare lo stesso plugin.
	if err := s.db.Unscoped().Delete(&rec).Error; err != nil {
		return err
	}
	s.removeStoredBinary(rec)
	logger.LogInfo(fmt.Sprintf("plugin disinstallato: %s", entryID))
	return nil
}

// removeStoredBinary rimuove il binario di rec se lo gestisce lo scanner e
// nessun altro plugin installato lo usa. I file dell'operatore (PLUGIN_DIR,
// InstallFromPath) non vengono mai toccati.
func (s *Service) removeStoredBinary(rec model.InstalledPlugin) {
	if rec.StorageObject != "" && s.files != nil {
		var n int64
		s.db.Model(&model.InstalledPlugin{}).Where("storage_object = ?", rec.StorageObject).Count(&n)
		if n == 0 {
			s.files.RemoveFile(rec.StorageObject)
			// Con S3 il binario eseguito è una copia locale scaricata
			// all'installazione: va rimossa anche quella.
			if rec.Path != "" && !s.pathReferenced(rec.Path) {
				if err := os.Remove(rec.Path); err != nil && !os.IsNotExist(err) {
					logger.LogErrorWithLine(err, fmt.Sprintf("rimozione copia locale %q", rec.Path))
				}
			}
		}
		return
	}
	if s.inInstallDir(rec.Path) {
		s.removeIfUnreferenced(rec.Path)
	}
}

// removeIfUnreferenced rimuove path, che deve stare nella install dir, se
// nessun plugin installato lo usa.
func (s *Service) removeIfUnreferenced(path string) {
	if !s.inInstallDir(path) || s.pathReferenced(path) {
		return
	}
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		logger.LogErrorWithLine(err, fmt.Sprintf("rimozione binario %q", path))
	}
}

func (s *Service) pathReferenced(path string) bool {
	var n int64
	s.db.Model(&model.InstalledPlugin{}).Where("path = ?", path).Count(&n)
	return n > 0
}

// inInstallDir indica se path sta dentro la install dir gestita.
func (s *Service) inInstallDir(path string) bool {
	abs, err := filepath.Abs(path)
	if err != nil {
		return false
	}
	base, err := filepath.Abs(s.installDir)
	if err != nil {
		return false
	}
	rel, err := filepath.Rel(base, abs)
	return err == nil && rel != "." && !isOutside(rel)
}

// isOutside indica se un percorso relativo esce dalla directory base.
func isOutside(rel string) bool {
	return rel == ".." || len(rel) >= 3 && rel[:3] == ".."+string(filepath.Separator)
}
