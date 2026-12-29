package plugins

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"

	"go-va-continous-scanner/logger"
	"go-va-continous-scanner/model"
)

// errIntegrity segnala un binario installato che non corrisponde più a quanto
// verificato all'installazione.
var errIntegrity = errors.New("integrità del binario non verificata")

// verifyStored ricontrolla, prima di caricarlo, che il binario su disco sia
// quello installato: checksum sha256 e, per i plugin firmati, firma.
//
// Senza questo controllo chiunque riesca a scrivere nella install dir (o nella
// copia locale dello storage) farebbe eseguire allo scanner, al riavvio, un
// binario arbitrario, anche in-process se il record è un .so fidato.
func (s *Service) verifyStored(rec model.InstalledPlugin) error {
	if rec.Checksum == "" && !rec.Signed {
		// Record di versioni precedenti, o seed di un file non leggibile:
		// non c'è nulla con cui confrontare. Si carica, ma lo si dice.
		logger.LogErrorWithoutErr(fmt.Sprintf("plugin %q senza checksum registrato: caricato SENZA verifica di integrità; reinstallalo per registrarne il checksum", rec.EntryID))
		return nil
	}
	data, err := os.ReadFile(rec.Path)
	if err != nil {
		return err
	}
	if rec.Checksum != "" {
		sum := sha256.Sum256(data)
		if got := hex.EncodeToString(sum[:]); got != rec.Checksum {
			return fmt.Errorf("%w: sha256 %s, registrato %s", errIntegrity, got, rec.Checksum)
		}
	}
	if rec.Signed {
		// Una chiave tolta da PLUGIN_KEYS_DIR vale come revoca: il plugin
		// firmato solo da lei non va più caricato.
		if s.verifier == nil || !s.verifier.HasKeys() {
			return fmt.Errorf("%w: plugin firmato ma nessuna chiave fidata configurata", errIntegrity)
		}
		if _, err := s.verifier.Verify(data, rec.Signature); err != nil {
			return fmt.Errorf("%w: firma non più valida: %v", errIntegrity, err)
		}
	}
	return nil
}

func fileChecksum(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
