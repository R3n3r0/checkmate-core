package evidencepack

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"sync"
)

// ScopoChiave è lo scopo della chiave derivata (settings.Cifratore) che fa
// da seme della chiave ed25519 dei pacchetti. È dedicato: la chiave dei
// link di approvazione ha il suo scopo, e le chiavi che firmano i plugin
// (plugins/keys) sono altre ancora. Chi ottiene una di queste non firma
// pacchetti di evidenze.
const ScopoChiave = "evidence-pack/ed25519"

// Firmatario firma i manifest dei pacchetti. La chiave privata si deriva al
// primo uso e non esce mai dall'host: né nel pacchetto, né nei log, né
// nelle risposte dell'API.
type Firmatario struct {
	seme func() ([]byte, error)

	mu   sync.Mutex
	priv ed25519.PrivateKey
}

// NuovoFirmatario prepara il firmatario: seme ritorna 32 byte, di solito
// cifratore.ChiaveDerivata(ScopoChiave).
func NuovoFirmatario(seme func() ([]byte, error)) *Firmatario {
	return &Firmatario{seme: seme}
}

func (f *Firmatario) chiave() (ed25519.PrivateKey, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	// Un errore non si ricorda: al prossimo run si riprova.
	if f.priv != nil {
		return f.priv, nil
	}
	if f.seme == nil {
		return nil, errors.New("seme della chiave di firma non configurato")
	}
	s, err := f.seme()
	if err != nil {
		// Il messaggio del cifratore può nominare il file della chiave:
		// resta fuori dal run.
		return nil, errors.New("chiave di firma del pacchetto non disponibile")
	}
	if len(s) != ed25519.SeedSize {
		return nil, fmt.Errorf("seme della chiave di firma di %d byte, attesi %d", len(s), ed25519.SeedSize)
	}
	f.priv = ed25519.NewKeyFromSeed(s)
	return f.priv, nil
}

// Firma ritorna la firma ed25519 di msg (64 byte).
func (f *Firmatario) Firma(msg []byte) ([]byte, error) {
	k, err := f.chiave()
	if err != nil {
		return nil, err
	}
	return ed25519.Sign(k, msg), nil
}

// ChiavePubblica è la chiave che verifica i pacchetti.
type ChiavePubblica struct {
	Algorithm string `json:"algorithm"`
	// KeyID sono i primi 16 caratteri esadecimali dello SHA-256 della
	// chiave grezza: lo riporta il manifest di ogni pacchetto.
	KeyID string `json:"key_id"`
	// PEM è la chiave in SubjectPublicKeyInfo, per openssl.
	PEM    string `json:"pem"`
	Base64 string `json:"base64"`
}

// Pubblica ritorna la chiave pubblica.
func (f *Firmatario) Pubblica() (ChiavePubblica, error) {
	k, err := f.chiave()
	if err != nil {
		return ChiavePubblica{}, err
	}
	pub := k.Public().(ed25519.PublicKey)
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return ChiavePubblica{}, err
	}
	return ChiavePubblica{
		Algorithm: "ed25519",
		KeyID:     idChiave(pub),
		PEM:       string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})),
		Base64:    base64.StdEncoding.EncodeToString(pub),
	}, nil
}

func idChiave(pub ed25519.PublicKey) string {
	h := sha256.Sum256(pub)
	return hex.EncodeToString(h[:])[:16]
}
