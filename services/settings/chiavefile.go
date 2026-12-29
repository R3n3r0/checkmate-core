package settings

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"go-va-continous-scanner/logger"
)

// decodificaChiave accetta base64 standard o URL-safe, con o senza padding,
// e pretende 32 byte (AES-256).
func decodificaChiave(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(s); err == nil {
			if len(b) != 32 {
				return nil, fmt.Errorf("la chiave deve essere di 32 byte in base64 (ne contiene %d): generala con \"openssl rand -base64 32\"", len(b))
			}
			return b, nil
		}
	}
	return nil, errors.New("la chiave non è in base64: generala con \"openssl rand -base64 32\"")
}

// leggiOCreaFile legge secret.key o, se manca e crea è true, lo genera.
// Il file nasce con O_EXCL: se un altro processo lo crea nello stesso
// momento, vince il primo e qui si legge il suo. Un file esistente non si
// sovrascrive mai, nemmeno se è illeggibile: perderlo vuol dire perdere i
// segreti cifrati con esso.
func leggiOCreaFile(path string, crea bool) ([]byte, error) {
	if path == "" {
		return nil, ErrChiaveMancante
	}
	key, err := leggiFileChiave(path)
	if err == nil || !errors.Is(err, fs.ErrNotExist) {
		return key, err
	}
	if !crea {
		return nil, fmt.Errorf("%w: né %s né il file %s", ErrChiaveMancante, EnvSecretKey, path)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("directory della chiave di cifratura: %w", err)
	}
	key = make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, fmt.Errorf("generazione della chiave di cifratura: %w", err)
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, fs.ErrExist) {
		return leggiFileChiave(path)
	}
	if err != nil {
		return nil, fmt.Errorf("creazione di %s: %w", path, err)
	}
	_, werr := f.WriteString(base64.StdEncoding.EncodeToString(key) + "\n")
	if werr == nil {
		werr = f.Sync()
	}
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		_ = os.Remove(path)
		return nil, fmt.Errorf("scrittura di %s: %w", path, werr)
	}
	logger.LogInfo(fmt.Sprintf("chiave di cifratura delle impostazioni generata in %s (permessi 0600): conservala, senza di essa i segreti salvati non si decifrano", path))
	return key, nil
}

func leggiFileChiave(path string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, err
		}
		return nil, fmt.Errorf("lettura di %s: %w", path, err)
	}
	if runtime.GOOS != "windows" {
		if st, err := os.Stat(path); err == nil && st.Mode().Perm()&0o077 != 0 {
			logger.LogInfo(fmt.Sprintf("attenzione: %s è leggibile da altri utenti (permessi %o): portalo a 0600", path, st.Mode().Perm()))
		}
	}
	key, err := decodificaChiave(string(bytes.TrimSpace(b)))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return key, nil
}
