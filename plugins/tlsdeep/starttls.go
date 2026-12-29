package main

// STARTTLS: il dialogo in chiaro che porta un servizio a TLS prima del
// ClientHello. Per ogni handshake il plugin apre una connessione nuova e
// ripete il dialogo: SMTP (EHLO, STARTTLS), IMAP (STARTTLS), POP3 (STLS),
// FTP (AUTH TLS), LDAP (StartTLS extended operation, RFC 4511) e
// PostgreSQL (SSLRequest). Nessuna credenziale, nessun comando oltre a
// quelli che servono ad arrivare al TLS. I dialoghi per protocollo sono in
// starttlsprotocolli.go.

import (
	"bufio"
	"errors"
	"fmt"
	"net"
	"time"
)

// Servizi riconosciuti. Quelli con la "s" finale sono a TLS implicito: il
// ClientHello parte subito, come per "tls".
const (
	servTLS      = "tls"
	servSMTP     = "smtp"
	servIMAP     = "imap"
	servPOP3     = "pop3"
	servFTP      = "ftp"
	servLDAP     = "ldap"
	servPostgres = "postgres"
	servSMTPS    = "smtps"
	servIMAPS    = "imaps"
	servPOP3S    = "pop3s"
	servFTPS     = "ftps"
	servLDAPS    = "ldaps"
)

// serviziNoti sono i valori ammessi in starttls.
var serviziNoti = []string{servTLS, servSMTP, servIMAP, servPOP3, servFTP, servLDAP, servPostgres, servSMTPS, servIMAPS, servPOP3S, servFTPS, servLDAPS}

// servizioPorta e' il servizio di default di una porta.
var servizioPorta = map[int]string{
	25: servSMTP, 587: servSMTP, 465: servSMTPS,
	143: servIMAP, 993: servIMAPS,
	110: servPOP3, 995: servPOP3S,
	21: servFTP, 990: servFTPS,
	389: servLDAP, 636: servLDAPS,
	5432: servPostgres,
}

func servizioDi(porta int, override map[int]string) string {
	if s, ok := override[porta]; ok {
		return s
	}
	if s, ok := servizioPorta[porta]; ok {
		return s
	}
	return servTLS
}

// conStartTLS dice se il servizio richiede un dialogo in chiaro.
func conStartTLS(s string) bool {
	switch s {
	case servSMTP, servIMAP, servPOP3, servFTP, servLDAP, servPostgres:
		return true
	}
	return false
}

// ErrStartTLS: il servizio non offre STARTTLS o lo rifiuta. Non e' un
// problema di rete: il controllo TLS non si puo' fare.
var ErrStartTLS = errors.New("STARTTLS non disponibile")

const (
	maxRiga  = 1024
	maxRighe = 64
)

// startTLS porta la connessione al punto in cui il server aspetta il
// ClientHello.
func startTLS(c net.Conn, servizio string, timeout time.Duration) error {
	if !conStartTLS(servizio) {
		return nil
	}
	_ = c.SetDeadline(time.Now().Add(timeout))
	defer c.SetDeadline(time.Time{})
	br := bufio.NewReaderSize(c, maxRiga)
	var err error
	switch servizio {
	case servSMTP:
		err = startSMTP(c, br)
	case servIMAP:
		err = startIMAP(c, br)
	case servPOP3:
		err = startPOP3(c, br)
	case servFTP:
		err = startFTP(c, br)
	case servLDAP:
		err = startLDAP(c, br)
	case servPostgres:
		err = startPostgres(c, br)
	}
	if err != nil {
		return err
	}
	// Il server non deve aver mandato altro dopo il via libera: quei byte
	// finirebbero davanti al ServerHello.
	if br.Buffered() > 0 {
		return fmt.Errorf("%w: dati inattesi dopo il comando", ErrStartTLS)
	}
	return nil
}

// leggiRisposta legge una risposta SMTP/FTP a piu' righe ("250-..." fino a
// "250 ...") e ne ritorna il codice e le righe.
func leggiRisposta(br *bufio.Reader) (string, []string, error) {
	var righe []string
	for i := 0; i < maxRighe; i++ {
		r, err := leggiRiga(br)
		if err != nil {
			return "", righe, err
		}
		righe = append(righe, r)
		if len(r) < 3 {
			return "", righe, fmt.Errorf("%w: risposta non valida", ErrStartTLS)
		}
		if len(r) == 3 || r[3] == ' ' {
			return r[:3], righe, nil
		}
	}
	return "", righe, fmt.Errorf("%w: risposta oltre %d righe", ErrStartTLS, maxRighe)
}

func leggiRiga(br *bufio.Reader) (string, error) {
	r, prefisso, err := br.ReadLine()
	if err != nil {
		return "", err
	}
	if prefisso {
		return "", fmt.Errorf("%w: riga oltre %d byte", ErrStartTLS, maxRiga)
	}
	return string(r), nil
}
