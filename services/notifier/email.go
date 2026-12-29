package notifier

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"go-va-continous-scanner/plugins/consegna"
	"go-va-continous-scanner/plugins/netguard"
	"mime"
	"net"
	"net/smtp"
	"strings"
	"time"
)

// inviaEmail consegna l'email via SMTP attraverso netguard, come inviaEmail
// del plugin notify. La password, se c'è, si legge dalla variabile indicata.
func (n *Notifier) inviaEmail(ctx context.Context, cfg Config, m messaggio) (string, error) {
	indirizzo := net.JoinHostPort(cfg.SMTPHost, fmt.Sprint(cfg.SMTPPort))
	dest := indirizzo
	var password string
	if cfg.SMTPPasswordEnv != "" {
		v, err := consegna.Segreto("smtp_password_env", cfg.SMTPPasswordEnv)
		if err != nil {
			return dest, err
		}
		password = v
	}
	msg := messaggioEmail(cfg, m)

	scadenza, _ := ctx.Deadline()
	if scadenza.IsZero() {
		scadenza = time.Now().Add(cfg.timeout())
	}
	d := netguard.Dialer(0)
	d.Deadline = scadenza

	var conn net.Conn
	var err error
	if cfg.TLS == TLSImplicito {
		conn, err = d.DialTLSContext(ctx, "tcp", indirizzo, &tls.Config{ServerName: cfg.SMTPHost, MinVersion: tls.VersionTLS12})
	} else {
		conn, err = d.DialContext(ctx, "tcp", indirizzo)
	}
	if err != nil {
		return dest, fmt.Errorf("connessione a %s: %w", indirizzo, netguard.SenzaURL(err))
	}
	defer conn.Close()
	_ = conn.SetDeadline(scadenza)

	c, err := smtp.NewClient(conn, cfg.SMTPHost)
	if err != nil {
		return dest, fmt.Errorf("handshake SMTP con %s: %w", cfg.SMTPHost, err)
	}
	defer c.Close()

	if cfg.TLS == TLSStartTLS {
		if ok, _ := c.Extension("STARTTLS"); ok {
			if err := c.StartTLS(&tls.Config{ServerName: cfg.SMTPHost, MinVersion: tls.VersionTLS12}); err != nil {
				return dest, fmt.Errorf("STARTTLS con %s: %w", cfg.SMTPHost, err)
			}
		} else if !cfg.AllowInsecure {
			return dest, fmt.Errorf("%s non offre STARTTLS: usa tls=implicit, oppure tls=none con allow_insecure", cfg.SMTPHost)
		}
	}
	if cfg.SMTPUser != "" {
		if err := c.Auth(smtp.PlainAuth("", cfg.SMTPUser, password, cfg.SMTPHost)); err != nil {
			return dest, fmt.Errorf("autenticazione SMTP: %w", err)
		}
	}
	if err := c.Mail(cfg.From); err != nil {
		return dest, fmt.Errorf("MAIL FROM: %w", err)
	}
	for _, a := range cfg.To {
		if err := c.Rcpt(strings.TrimSpace(a)); err != nil {
			return dest, fmt.Errorf("RCPT TO: %w", err)
		}
	}
	w, err := c.Data()
	if err != nil {
		return dest, fmt.Errorf("DATA: %w", err)
	}
	if _, err := w.Write(msg); err != nil {
		return dest, fmt.Errorf("scrittura del messaggio: %w", err)
	}
	if err := w.Close(); err != nil {
		return dest, fmt.Errorf("chiusura del messaggio: %w", err)
	}
	_ = c.Quit()
	return dest, nil
}

// messaggioEmail costruisce il messaggio RFC 5322 (solo testo). L'oggetto
// passa per l'encoding MIME, così accenti ed emoji arrivano leggibili. net/smtp
// fa il dot-stuffing da sé.
func messaggioEmail(cfg Config, m messaggio) []byte {
	var b bytes.Buffer
	fmt.Fprintf(&b, "From: %s\r\n", cfg.From)
	fmt.Fprintf(&b, "To: %s\r\n", strings.Join(cfg.To, ", "))
	fmt.Fprintf(&b, "Subject: %s\r\n", mime.QEncoding.Encode("utf-8", m.oggettoEmail()))
	b.WriteString("MIME-Version: 1.0\r\n")
	b.WriteString("Content-Type: text/plain; charset=utf-8\r\n")
	b.WriteString("\r\n")
	for _, riga := range strings.Split(corpoEmailTesto(m), "\n") {
		b.WriteString(strings.TrimSuffix(riga, "\r") + "\r\n")
	}
	return b.Bytes()
}
