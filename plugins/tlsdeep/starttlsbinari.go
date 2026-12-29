package main

// Dialoghi STARTTLS dei protocolli binari: LDAP (StartTLS extended
// operation, RFC 4511) e PostgreSQL (SSLRequest).

import (
	"bufio"
	"bytes"
	"fmt"
	"net"
)

// oidStartTLS e' l'operazione estesa StartTLS di LDAP.
const oidStartTLS = "1.3.6.1.4.1.1466.20037"

// richiestaLDAP e' un LDAPMessage con messageID 1 e una ExtendedRequest
// ([APPLICATION 23]) con requestName [0] = oidStartTLS.
var richiestaLDAP = func() []byte {
	oid := []byte(oidStartTLS)
	ext := append([]byte{0x80, byte(len(oid))}, oid...)
	op := append([]byte{0x77, byte(len(ext))}, ext...)
	msg := append([]byte{0x02, 0x01, 0x01}, op...)
	return append([]byte{0x30, byte(len(msg))}, msg...)
}()

func startLDAP(c net.Conn, br *bufio.Reader) error {
	if _, err := c.Write(richiestaLDAP); err != nil {
		return err
	}
	// La risposta e' un LDAPMessage: SEQUENCE, messageID, ExtendedResponse
	// ([APPLICATION 24]) che comincia con resultCode (ENUMERATED).
	intest := make([]byte, 2)
	if _, err := ioReadFull(br, intest); err != nil {
		return err
	}
	if intest[0] != 0x30 {
		return fmt.Errorf("%w: risposta LDAP non valida", ErrStartTLS)
	}
	n := int(intest[1])
	if n&0x80 != 0 {
		k := n & 0x7f
		if k == 0 || k > 2 {
			return fmt.Errorf("%w: risposta LDAP non valida", ErrStartTLS)
		}
		lb := make([]byte, k)
		if _, err := ioReadFull(br, lb); err != nil {
			return err
		}
		n = 0
		for _, b := range lb {
			n = n<<8 | int(b)
		}
	}
	if n > 4096 {
		return fmt.Errorf("%w: risposta LDAP troppo lunga", ErrStartTLS)
	}
	corpo := make([]byte, n)
	if _, err := ioReadFull(br, corpo); err != nil {
		return err
	}
	i := bytes.IndexByte(corpo, 0x78)
	if i < 0 || i+5 > len(corpo) {
		return fmt.Errorf("%w: risposta LDAP senza ExtendedResponse", ErrStartTLS)
	}
	// Salta la lunghezza dell'ExtendedResponse (corta o lunga).
	j := i + 2
	if corpo[i+1]&0x80 != 0 {
		j += int(corpo[i+1] & 0x7f)
	}
	if j+3 > len(corpo) || corpo[j] != 0x0a || corpo[j+1] != 0x01 {
		return fmt.Errorf("%w: risposta LDAP non valida", ErrStartTLS)
	}
	if corpo[j+2] != 0 {
		return fmt.Errorf("%w: StartTLS rifiutato (resultCode %d)", ErrStartTLS, corpo[j+2])
	}
	return nil
}

func startPostgres(c net.Conn, br *bufio.Reader) error {
	// SSLRequest: lunghezza 8, codice 80877103.
	if _, err := c.Write([]byte{0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f}); err != nil {
		return err
	}
	b, err := br.ReadByte()
	if err != nil {
		return err
	}
	if b != 'S' {
		return fmt.Errorf("%w: il server PostgreSQL non accetta SSL", ErrStartTLS)
	}
	return nil
}

func ioReadFull(br *bufio.Reader, b []byte) (int, error) {
	n := 0
	for n < len(b) {
		k, err := br.Read(b[n:])
		n += k
		if err != nil {
			return n, err
		}
	}
	return n, nil
}
