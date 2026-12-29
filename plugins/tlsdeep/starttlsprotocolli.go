package main

// I dialoghi in chiaro specifici di ogni protocollo che portano la
// connessione al punto in cui il server aspetta il ClientHello.

import (
	"bufio"
	"fmt"
	"net"
	"strings"
)

func startSMTP(c net.Conn, br *bufio.Reader) error {
	if cod, _, err := leggiRisposta(br); err != nil {
		return err
	} else if cod != "220" {
		return fmt.Errorf("%w: banner SMTP %s", ErrStartTLS, cod)
	}
	if _, err := c.Write([]byte("EHLO checkmate.invalid\r\n")); err != nil {
		return err
	}
	cod, righe, err := leggiRisposta(br)
	if err != nil {
		return err
	}
	offerto := false
	for _, r := range righe {
		if len(r) > 4 && strings.EqualFold(strings.TrimSpace(r[4:]), "STARTTLS") {
			offerto = true
		}
	}
	if cod != "250" || !offerto {
		return fmt.Errorf("%w: il server SMTP non annuncia STARTTLS", ErrStartTLS)
	}
	if _, err := c.Write([]byte("STARTTLS\r\n")); err != nil {
		return err
	}
	if cod, _, err := leggiRisposta(br); err != nil {
		return err
	} else if cod != "220" {
		return fmt.Errorf("%w: STARTTLS rifiutato (%s)", ErrStartTLS, cod)
	}
	return nil
}

func startIMAP(c net.Conn, br *bufio.Reader) error {
	r, err := leggiRiga(br)
	if err != nil {
		return err
	}
	if !strings.HasPrefix(strings.ToUpper(r), "* OK") {
		return fmt.Errorf("%w: banner IMAP inatteso", ErrStartTLS)
	}
	if _, err := c.Write([]byte("cm1 STARTTLS\r\n")); err != nil {
		return err
	}
	for i := 0; i < maxRighe; i++ {
		r, err := leggiRiga(br)
		if err != nil {
			return err
		}
		if strings.HasPrefix(r, "cm1 ") {
			if strings.HasPrefix(strings.ToUpper(r[4:]), "OK") {
				return nil
			}
			return fmt.Errorf("%w: STARTTLS rifiutato", ErrStartTLS)
		}
	}
	return fmt.Errorf("%w: nessuna risposta a STARTTLS", ErrStartTLS)
}

func startPOP3(c net.Conn, br *bufio.Reader) error {
	r, err := leggiRiga(br)
	if err != nil {
		return err
	}
	if !strings.HasPrefix(r, "+OK") {
		return fmt.Errorf("%w: banner POP3 inatteso", ErrStartTLS)
	}
	if _, err := c.Write([]byte("STLS\r\n")); err != nil {
		return err
	}
	if r, err = leggiRiga(br); err != nil {
		return err
	}
	if !strings.HasPrefix(r, "+OK") {
		return fmt.Errorf("%w: STLS rifiutato", ErrStartTLS)
	}
	return nil
}

func startFTP(c net.Conn, br *bufio.Reader) error {
	if cod, _, err := leggiRisposta(br); err != nil {
		return err
	} else if cod != "220" {
		return fmt.Errorf("%w: banner FTP %s", ErrStartTLS, cod)
	}
	if _, err := c.Write([]byte("AUTH TLS\r\n")); err != nil {
		return err
	}
	if cod, _, err := leggiRisposta(br); err != nil {
		return err
	} else if cod != "234" {
		return fmt.Errorf("%w: AUTH TLS rifiutato (%s)", ErrStartTLS, cod)
	}
	return nil
}
