package plugins

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"go-va-continous-scanner/logger"
)

// Verifier verifica le firme ed25519 dei plugin contro un insieme di chiavi
// pubbliche fidate. È la base del modello "marketplace": un plugin di terze
// parti è accettato come fidato solo se firmato da una chiave che l'operatore
// ha esplicitamente installato tra quelle fidate.
type Verifier struct {
	keys map[string]ed25519.PublicKey // keyID -> chiave pubblica
}

// KeyID deriva un identificatore stabile e corto dalla chiave pubblica.
func KeyID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:])[:16]
}

// LoadTrustedKeys carica le chiavi pubbliche fidate da una directory. Ogni file
// contiene una chiave pubblica ed25519 in base64. Una directory assente o vuota
// produce un Verifier senza chiavi (nessuna firma sarà valida).
func LoadTrustedKeys(dir string) (*Verifier, error) {
	v := &Verifier{keys: map[string]ed25519.PublicKey{}}
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return v, nil
		}
		return nil, err
	}
	for _, de := range entries {
		if de.IsDir() {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(dir, de.Name()))
		if err != nil {
			continue
		}
		pub, err := decodePublicKey(raw)
		if err != nil {
			logger.LogErrorWithLine(err, fmt.Sprintf("chiave fidata %q ignorata", de.Name()))
			continue
		}
		id := KeyID(pub)
		v.keys[id] = pub
		logger.LogInfo(fmt.Sprintf("chiave fidata caricata: %s (%s)", id, de.Name()))
	}
	return v, nil
}

// HasKeys indica se ci sono chiavi fidate configurate.
func (v *Verifier) HasKeys() bool { return len(v.keys) > 0 }

// Verify controlla che signatureB64 sia una firma ed25519 valida di data,
// prodotta da una delle chiavi fidate. Ritorna il keyID del firmatario.
func (v *Verifier) Verify(data []byte, signatureB64 string) (string, error) {
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(signatureB64))
	if err != nil {
		return "", fmt.Errorf("firma non in base64 valido: %w", err)
	}
	if len(sig) != ed25519.SignatureSize {
		return "", fmt.Errorf("dimensione firma non valida")
	}
	for id, pub := range v.keys {
		if ed25519.Verify(pub, data, sig) {
			return id, nil
		}
	}
	return "", fmt.Errorf("nessuna chiave fidata verifica la firma")
}

// decodePublicKey interpreta il contenuto di un file chiave come chiave pubblica
// ed25519 in base64 (ignorando spazi e righe di commento che iniziano con '#').
func decodePublicKey(raw []byte) (ed25519.PublicKey, error) {
	var b64 string
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		b64 = line
		break
	}
	if b64 == "" {
		return nil, fmt.Errorf("file chiave vuoto")
	}
	dec, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return nil, fmt.Errorf("chiave non in base64 valido: %w", err)
	}
	if len(dec) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("dimensione chiave pubblica non valida (%d, attesi %d)", len(dec), ed25519.PublicKeySize)
	}
	return ed25519.PublicKey(dec), nil
}
