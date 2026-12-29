package approvals

// Link firmati.
//
// Un link firmato decide una richiesta senza login. Porta un token
//
//	<id richiesta>.<a|r>.<scadenza unix>.<nonce>.<firma>
//
// dove la firma è HMAC-SHA256, con una chiave derivata dalla chiave dei
// segreti del server (settings.Cifratore.ChiaveDerivata), su tutto ciò che
// la precede. Il token vale:
//
//   - per una richiesta sola e per una decisione sola (approva o rifiuta):
//     non si trasforma un link di rifiuto in uno di approvazione;
//   - fino alla scadenza della richiesta;
//   - una volta: la decisione passa la richiesta da pending a deciso con un
//     UPDATE condizionato, e da lì nessun token della richiesta vale più;
//   - solo con il nonce della richiesta: il database ne tiene lo sha256,
//     quindi chi legge il database non ricostruisce i link, e un link di una
//     richiesta precedente (stesso ID dopo un ripristino) non vale.
//
// Il token sta nel frammento dell'URL (/approve#t=...): il browser non lo
// manda al server con la GET della pagina, non finisce nei log di accesso né
// nell'header Referer, e un'anteprima dei link (Slack, Teams) non decide
// nulla. La pagina lo manda con una POST quando la persona conferma.

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"go-va-continous-scanner/model"
)

// Decisioni codificate nel token.
const (
	codiceApprova = "a"
	codiceRifiuta = "r"
)

// maxToken limita la lunghezza di un token letto da una richiesta.
const maxToken = 256

// ErrTokenNonValido è l'errore di ogni token che non vale: malformato,
// firma sbagliata, scaduto. Volutamente uno solo, senza dettagli: chi prova
// token a caso non impara nulla.
var ErrTokenNonValido = errors.New("link non valido o scaduto")

// Firma crea e verifica i token. Chiave è la chiave HMAC (32 byte).
type Firma struct {
	Chiave []byte
}

var b64 = base64.RawURLEncoding

// nuovoNonce genera il nonce di una richiesta e il suo sha256 da salvare.
func nuovoNonce() (nonce, hash string, err error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", "", fmt.Errorf("generazione del nonce: %w", err)
	}
	nonce = b64.EncodeToString(buf)
	return nonce, hashNonce(nonce), nil
}

func hashNonce(nonce string) string {
	s := sha256.Sum256([]byte(nonce))
	return hex.EncodeToString(s[:])
}

func (f Firma) mac(corpo string) []byte {
	m := hmac.New(sha256.New, f.Chiave)
	m.Write([]byte("checkmate-approval-v1|" + corpo))
	return m.Sum(nil)
}

// Token crea il token di una decisione.
func (f Firma) Token(id uint, decisione model.ApprovalStatus, scade time.Time, nonce string) (string, error) {
	if len(f.Chiave) < 32 {
		return "", errors.New("chiave di firma dei link non disponibile")
	}
	var codice string
	switch decisione {
	case model.ApprovalApproved:
		codice = codiceApprova
	case model.ApprovalRejected:
		codice = codiceRifiuta
	default:
		return "", fmt.Errorf("decisione %q non firmabile", decisione)
	}
	corpo := fmt.Sprintf("%d.%s.%d.%s", id, codice, scade.Unix(), nonce)
	return corpo + "." + b64.EncodeToString(f.mac(corpo)), nil
}

// tokenLetto è il contenuto di un token con la firma verificata.
type tokenLetto struct {
	id        uint
	decisione model.ApprovalStatus
	scade     time.Time
	nonce     string
}

// Verifica controlla firma e scadenza del token. Che la richiesta esista,
// sia ancora aperta e abbia lo stesso nonce lo controlla chi decide.
func (f Firma) Verifica(token string, ora time.Time) (tokenLetto, error) {
	if len(f.Chiave) < 32 || len(token) == 0 || len(token) > maxToken {
		return tokenLetto{}, ErrTokenNonValido
	}
	parti := strings.Split(token, ".")
	if len(parti) != 5 {
		return tokenLetto{}, ErrTokenNonValido
	}
	corpo := strings.Join(parti[:4], ".")
	firma, err := b64.DecodeString(parti[4])
	if err != nil || subtle.ConstantTimeCompare(firma, f.mac(corpo)) != 1 {
		return tokenLetto{}, ErrTokenNonValido
	}
	id, err := strconv.ParseUint(parti[0], 10, 32)
	if err != nil || id == 0 {
		return tokenLetto{}, ErrTokenNonValido
	}
	var d model.ApprovalStatus
	switch parti[1] {
	case codiceApprova:
		d = model.ApprovalApproved
	case codiceRifiuta:
		d = model.ApprovalRejected
	default:
		return tokenLetto{}, ErrTokenNonValido
	}
	sec, err := strconv.ParseInt(parti[2], 10, 64)
	if err != nil {
		return tokenLetto{}, ErrTokenNonValido
	}
	scade := time.Unix(sec, 0)
	if !ora.Before(scade) {
		return tokenLetto{}, ErrTokenNonValido
	}
	return tokenLetto{id: uint(id), decisione: d, scade: scade, nonce: parti[3]}, nil
}

// nonceUguale confronta il nonce del token con l'hash salvato.
func nonceUguale(nonce, hash string) bool {
	if nonce == "" || hash == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(hashNonce(nonce)), []byte(hash)) == 1
}
