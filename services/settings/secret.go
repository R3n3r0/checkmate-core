package settings

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"sync"
)

// EnvSecretKey è la variabile con la chiave di cifratura dei segreti salvati
// nel database: 32 byte in base64.
const EnvSecretKey = "CHECKMATE_SECRET_KEY"

// EnvSecretKeyFile sposta il file della chiave generata (default secret.key
// nella directory dei dati, vedi config.DataDir).
const EnvSecretKeyFile = "CHECKMATE_SECRET_KEY_FILE"

// NomeFileChiave è il nome del file della chiave generata.
const NomeFileChiave = "secret.key"

// prefissoCifrato marca il formato del testo cifrato: "v1:" + base64(nonce ‖
// ciphertext ‖ tag), AES-256-GCM.
const prefissoCifrato = "v1:"

// ErrChiaveMancante: c'è un segreto cifrato da leggere ma la chiave non c'è
// (né CHECKMATE_SECRET_KEY né il file). Non se ne genera una nuova: non
// decifrerebbe comunque.
var ErrChiaveMancante = errors.New("chiave di cifratura mancante")

// Cifratore cifra e decifra i segreti delle impostazioni con AES-256-GCM.
// La chiave viene da CHECKMATE_SECRET_KEY o, se non è impostata, dal file
// secret.key, generato al primo segreto da cifrare (O_EXCL, permessi 0600) e
// mai sovrascritto.
type Cifratore struct {
	env  string // valore di CHECKMATE_SECRET_KEY
	file string // percorso di secret.key

	mu   sync.Mutex
	aead cipher.AEAD
	// grezza è la chiave, che serve solo a derivarne altre (ChiaveDerivata):
	// non esce mai dal package.
	grezza []byte
}

// ChiaveDerivata ritorna una chiave di 32 byte per lo scopo indicato,
// derivata dalla chiave dei segreti con HMAC-SHA256: chi ne conosce una non
// risale né alla chiave dei segreti né alle chiavi degli altri scopi. La usa
// la firma dei link di approvazione (services/approvals). Se non c'è ancora
// una chiave, la genera come Cifra.
func (c *Cifratore) ChiaveDerivata(scopo string) ([]byte, error) {
	if strings.TrimSpace(scopo) == "" {
		return nil, errors.New("scopo della chiave derivata mancante")
	}
	if _, err := c.chiave(true); err != nil {
		return nil, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	mac := hmac.New(sha256.New, c.grezza)
	mac.Write([]byte("checkmate/derivata/v1/" + scopo))
	return mac.Sum(nil), nil
}

// NuovoCifratore prepara il cifratore; la chiave si legge (o si genera) al
// primo uso.
func NuovoCifratore(envKey, file string) *Cifratore {
	return &Cifratore{env: strings.TrimSpace(envKey), file: file}
}

// FonteChiave dice da dove arriva la chiave: "env" o "file". Serve alla console e ai log, mai la chiave stessa.
func (c *Cifratore) FonteChiave() string {
	if c.env != "" {
		return "env"
	}
	return "file"
}

// FileChiave è il percorso del file della chiave (vuoto se la chiave arriva
// dall'ambiente).
func (c *Cifratore) FileChiave() string {
	if c.env != "" {
		return ""
	}
	return c.file
}

// VerificaAmbiente controlla subito CHECKMATE_SECRET_KEY, se è impostata:
// una chiave malformata deve fermare l'avvio, non il primo salvataggio.
func (c *Cifratore) VerificaAmbiente() error {
	if c.env == "" {
		return nil
	}
	_, err := c.chiave(false)
	return err
}

// Cifra cifra un segreto. aad lega il testo cifrato al suo uso (il nome
// dell'impostazione): copiato su un'altra impostazione non si decifra.
func (c *Cifratore) Cifra(segreto, aad string) (string, error) {
	aead, err := c.chiave(true)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", fmt.Errorf("generazione del nonce: %w", err)
	}
	out := aead.Seal(nonce, nonce, []byte(segreto), []byte(aad))
	return prefissoCifrato + base64.StdEncoding.EncodeToString(out), nil
}

// Decifra è l'inverso di Cifra. Gli errori non contengono né il testo
// cifrato né la chiave.
func (c *Cifratore) Decifra(cifrato, aad string) (string, error) {
	if !strings.HasPrefix(cifrato, prefissoCifrato) {
		return "", errors.New("segreto in un formato sconosciuto")
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(cifrato, prefissoCifrato))
	if err != nil {
		return "", errors.New("segreto cifrato illeggibile")
	}
	aead, err := c.chiave(false)
	if err != nil {
		return "", err
	}
	if len(raw) < aead.NonceSize()+aead.Overhead() {
		return "", errors.New("segreto cifrato troncato")
	}
	n := aead.NonceSize()
	pt, err := aead.Open(nil, raw[:n], raw[n:], []byte(aad))
	if err != nil {
		return "", errors.New("il segreto non si decifra con la chiave attuale (CHECKMATE_SECRET_KEY o secret.key sono cambiati?)")
	}
	return string(pt), nil
}

// chiave carica la chiave una volta sola. crea dice se, senza variabile e
// senza file, se ne può generare una: sì per cifrare, no per decifrare.
func (c *Cifratore) chiave(crea bool) (cipher.AEAD, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.aead != nil {
		return c.aead, nil
	}
	var key []byte
	var err error
	if c.env != "" {
		key, err = decodificaChiave(c.env)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", EnvSecretKey, err)
		}
	} else {
		key, err = leggiOCreaFile(c.file, crea)
		if err != nil {
			return nil, err
		}
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("chiave di cifratura: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("chiave di cifratura: %w", err)
	}
	c.aead = aead
	c.grezza = key
	return aead, nil
}
