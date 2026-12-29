package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"go-va-continous-scanner/plugins/findingkit"
	"go-va-continous-scanner/plugins/netguard"
)

// errChiaveHost distingue la verifica della chiave host fallita.
var errChiaveHost = errors.New("verifica della chiave host fallita")

// Connetti apre la connessione via netguard, verifica la chiave host e si
// autentica. La cancellazione del contesto chiude la connessione.
func Connetti(ctx context.Context, host string, o opzioni) (*ssh.Client, func(), error) {
	indirizzo := net.JoinHostPort(host, strconv.Itoa(o.porta))
	var auth []ssh.AuthMethod
	if len(o.chiave) > 0 {
		var firmatario ssh.Signer
		var err error
		if len(o.passphrase) > 0 {
			firmatario, err = ssh.ParsePrivateKeyWithPassphrase(o.chiave, o.passphrase)
		} else {
			firmatario, err = ssh.ParsePrivateKey(o.chiave)
		}
		if err != nil {
			var mp *ssh.PassphraseMissingError
			if errors.As(err, &mp) {
				return nil, nil, fmt.Errorf("la chiave privata in private_key_env e' cifrata: indica passphrase_env")
			}
			// Il messaggio della libreria non contiene la chiave, ma resta
			// generico per non dare indizi sul contenuto.
			return nil, nil, fmt.Errorf("la chiave privata in private_key_env non e' leggibile (attesa PEM o OpenSSH)")
		}
		auth = append(auth, ssh.PublicKeys(firmatario))
	}
	if o.password != "" {
		pw := o.password
		auth = append(auth, ssh.Password(pw))
		auth = append(auth, ssh.KeyboardInteractive(func(_, _ string, domande []string, _ []bool) ([]string, error) {
			// Solo la domanda della password: qualunque altro dialogo (OTP,
			// cambio password) resta senza risposta.
			r := make([]string, len(domande))
			for i, d := range domande {
				if strings.Contains(strings.ToLower(d), "password") {
					r[i] = pw
				}
			}
			return r, nil
		}))
	}
	cfg := &ssh.ClientConfig{
		User:              o.cfg.Utente,
		Auth:              auth,
		HostKeyCallback:   o.attese.verifica(host, o.porta),
		HostKeyAlgorithms: o.attese.algoritmi(host, o.porta),
		Timeout:           o.timeout,
		ClientVersion:     "SSH-2.0-checkmate_ssh-host-inventory",
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, fmt.Errorf("interrotto: %w", err)
	}
	conn, err := netguard.Dialer(o.timeout).DialContext(ctx, "tcp", indirizzo)
	if err != nil {
		return nil, nil, fmt.Errorf("connessione a %s fallita: %w", indirizzo, err)
	}
	conn.SetDeadline(time.Now().Add(o.timeout))
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	c, canali, richieste, err := ssh.NewClientConn(conn, indirizzo, cfg)
	if err != nil {
		stop()
		conn.Close()
		return nil, nil, traduciHandshake(indirizzo, err)
	}
	conn.SetDeadline(time.Time{})
	client := ssh.NewClient(c, canali, richieste)
	chiudi := func() {
		stop()
		client.Close()
	}
	return client, chiudi, nil
}

// traduciHandshake rende leggibili gli errori della libreria, senza mai
// riportare credenziali (la libreria non le cita comunque).
func traduciHandshake(indirizzo string, err error) error {
	s := err.Error()
	var ne net.Error
	switch {
	case errors.Is(err, errChiaveHost) || strings.Contains(s, errChiaveHost.Error()):
		return fmt.Errorf("%s: %s", indirizzo, strings.TrimPrefix(s, "ssh: handshake failed: "))
	case strings.Contains(s, "unable to authenticate"):
		return fmt.Errorf("%s: autenticazione rifiutata per l'utente indicato (controlla user e le credenziali nelle variabili d'ambiente)", indirizzo)
	case errors.As(err, &ne) && ne.Timeout():
		return fmt.Errorf("%s: tempo scaduto durante l'handshake SSH", indirizzo)
	}
	return fmt.Errorf("%s: handshake SSH fallito: %s", indirizzo, findingkit.Tronca(s, 200))
}
