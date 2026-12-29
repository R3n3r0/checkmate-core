package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"mime"
	"net"
	"net/smtp"
	"os"
	"strings"

	"go-va-continous-scanner/plugins/netguard"
	legami "go-va-continous-scanner/plugins/segreti"
)

// messaggioEmail costruisce il messaggio RFC 5322. L'oggetto passa per
// l'encoding MIME: un titolo con accenti o emoji altrimenti arriva illeggibile.
// Con un allegato il messaggio diventa multipart/mixed: il testo, poi il
// file in base64.
func messaggioEmail(cfg config, a allarme, all *allegato) []byte {
	oggetto := strings.TrimSpace(cfg.Oggetto)
	if oggetto == "" {
		oggetto = fmt.Sprintf("[%s] %s", strings.ToUpper(a.Severita), a.Titolo)
	}
	corpo := a.Sommario
	if a.Dettagli != nil {
		if b, err := json.MarshalIndent(a.Dettagli, "", "  "); err == nil {
			corpo += "\n\n--\n" + string(b)
		}
	}
	if a.Impronta != "" {
		corpo += "\n\nimpronta: " + a.Impronta
	}
	var m bytes.Buffer
	fmt.Fprintf(&m, "From: %s\r\n", cfg.Da)
	fmt.Fprintf(&m, "To: %s\r\n", strings.Join(cfg.A, ", "))
	fmt.Fprintf(&m, "Subject: %s\r\n", mime.QEncoding.Encode("utf-8", oggetto))
	m.WriteString("MIME-Version: 1.0\r\n")
	confine := ""
	if all != nil {
		// Il confine non può comparire nel testo: è fatto di caratteri che
		// il corpo in base64 non contiene, e il testo è dell'host.
		confine = "checkmate-" + fmt.Sprintf("%x", sha256.Sum256(all.Corpo))[:32]
		fmt.Fprintf(&m, "Content-Type: multipart/mixed; boundary=\"%s\"\r\n\r\n", confine)
		fmt.Fprintf(&m, "--%s\r\n", confine)
	}
	m.WriteString("Content-Type: text/plain; charset=utf-8\r\n")
	m.WriteString("\r\n")
	// Terminatori di riga CRLF come vuole il formato. NON si fa dot-stuffing
	// qui: il writer di net/smtp e' un textproto.DotWriter e lo fa gia' lui —
	// raddoppiare i punti una seconda volta li farebbe arrivare doppi.
	for _, riga := range strings.Split(corpo, "\n") {
		r := strings.TrimSuffix(riga, "\r")
		if confine != "" && strings.HasPrefix(r, "--"+confine) {
			// Un testo che imita il confine chiuderebbe la parte.
			r = " " + r
		}
		m.WriteString(r + "\r\n")
	}
	if all != nil {
		fmt.Fprintf(&m, "--%s\r\n", confine)
		fmt.Fprintf(&m, "Content-Type: %s; name=\"%s\"\r\n", all.Tipo, all.Nome)
		m.WriteString("Content-Transfer-Encoding: base64\r\n")
		fmt.Fprintf(&m, "Content-Disposition: attachment; filename=\"%s\"\r\n\r\n", all.Nome)
		scriviBase64(&m, all.Corpo)
		fmt.Fprintf(&m, "--%s--\r\n", confine)
	}
	return m.Bytes()
}

func inviaEmail(ctx context.Context, cfg config, a allarme, all *allegato) (string, error) {
	if strings.TrimSpace(cfg.Host) == "" {
		return "", fmt.Errorf("smtp_host mancante")
	}
	if strings.TrimSpace(cfg.Da) == "" {
		return "", fmt.Errorf("from mancante")
	}
	if len(cfg.A) == 0 {
		return "", fmt.Errorf("nessun destinatario: valorizza to")
	}
	porta := cfg.Porta
	if porta == 0 {
		porta = 587
	}
	modo := strings.ToLower(strings.TrimSpace(cfg.TLS))
	if modo == "" {
		modo = "starttls"
	}
	var password string
	if n := strings.TrimSpace(cfg.PasswordEnv); n != "" {
		// Chi scrive il workflow sceglie smtp_host: la password va solo a
		// quelli a cui l'operatore l'ha legata.
		if err := legami.Legato(n, cfg.Host); err != nil {
			return "", fmt.Errorf("password_env: %w", err)
		}
		password = os.Getenv(n)
		if password == "" {
			return "", fmt.Errorf("la variabile d'ambiente %q e' vuota o non impostata: contiene la password SMTP", n)
		}
	}
	// Autenticarsi su un canale in chiaro spedirebbe le credenziali in rete
	// leggibili da chiunque: si rifiuta, a meno di una scelta esplicita.
	if modo == "none" && !cfg.PermettiChiro {
		return "", fmt.Errorf("tls=none invia (e autentica) in chiaro: se e' davvero cio' che vuoi imposta allow_insecure")
	}

	indirizzo := net.JoinHostPort(cfg.Host, fmt.Sprint(porta))
	scadenza, _ := ctx.Deadline()
	d := netguard.Dialer(0)
	if !scadenza.IsZero() {
		d.Deadline = scadenza
	}

	var conn net.Conn
	var err error
	if modo == "implicit" {
		conn, err = d.DialTLSContext(ctx, "tcp", indirizzo, &tls.Config{ServerName: cfg.Host})
	} else {
		conn, err = d.DialContext(ctx, "tcp", indirizzo)
	}
	if err != nil {
		return "", fmt.Errorf("connessione a %s: %w", indirizzo, err)
	}
	defer conn.Close()
	if !scadenza.IsZero() {
		_ = conn.SetDeadline(scadenza)
	}

	c, err := smtp.NewClient(conn, cfg.Host)
	if err != nil {
		return "", fmt.Errorf("handshake SMTP con %s: %w", cfg.Host, err)
	}
	defer c.Close()

	if modo == "starttls" {
		if ok, _ := c.Extension("STARTTLS"); !ok {
			if !cfg.PermettiChiro {
				return "", fmt.Errorf("%s non offre STARTTLS: usa tls=implicit, oppure tls=none con allow_insecure", cfg.Host)
			}
		} else if err := c.StartTLS(&tls.Config{ServerName: cfg.Host}); err != nil {
			return "", fmt.Errorf("STARTTLS con %s: %w", cfg.Host, err)
		}
	}

	if cfg.Utente != "" {
		if err := c.Auth(smtp.PlainAuth("", cfg.Utente, password, cfg.Host)); err != nil {
			return "", fmt.Errorf("autenticazione SMTP: %w", err)
		}
	}
	if err := c.Mail(cfg.Da); err != nil {
		return "", fmt.Errorf("MAIL FROM: %w", err)
	}
	for _, dest := range cfg.A {
		if err := c.Rcpt(strings.TrimSpace(dest)); err != nil {
			return "", fmt.Errorf("RCPT TO %s: %w", dest, err)
		}
	}
	w, err := c.Data()
	if err != nil {
		return "", fmt.Errorf("DATA: %w", err)
	}
	if _, err := w.Write(messaggioEmail(cfg, a, all)); err != nil {
		return "", fmt.Errorf("scrittura del messaggio: %w", err)
	}
	if err := w.Close(); err != nil {
		return "", fmt.Errorf("chiusura del messaggio: %w", err)
	}
	_ = c.Quit()
	if all != nil {
		return fmt.Sprintf("inviata a %s con allegato %s (%d byte)", strings.Join(cfg.A, ", "), all.Nome, len(all.Corpo)), nil
	}
	return fmt.Sprintf("inviata a %s", strings.Join(cfg.A, ", ")), nil
}
