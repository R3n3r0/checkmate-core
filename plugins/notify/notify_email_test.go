package main

import (
	"bufio"
	"fmt"
	"net"
	"strings"
	"sync"
	"testing"
)

// Autenticarsi in chiaro spedirebbe le credenziali leggibili in rete: deve
// essere una scelta esplicita, non il ripiego automatico.
func TestNotifyEmailRifiutaChiaroSenzaConsenso(t *testing.T) {
	_, err := esegui(t, `{"channel":"email","smtp_host":"127.0.0.1","tls":"none","from":"a@b.c","to":["d@e.f"]}`,
		map[string]any{"alert": allarmeTipo})
	if err == nil || !strings.Contains(err.Error(), "allow_insecure") {
		t.Fatalf("atteso il rifiuto dell'invio in chiaro, ho %v", err)
	}
}

func TestNotifyEmailConfigIncompleta(t *testing.T) {
	casi := map[string]string{
		"host":         `{"channel":"email","from":"a@b.c","to":["d@e.f"],"tls":"none","allow_insecure":true}`,
		"mittente":     `{"channel":"email","smtp_host":"h","to":["d@e.f"],"tls":"none","allow_insecure":true}`,
		"destinatari":  `{"channel":"email","smtp_host":"h","from":"a@b.c","tls":"none","allow_insecure":true}`,
		"password_env": `{"channel":"email","smtp_host":"h","from":"a@b.c","to":["d@e.f"],"smtp_password_env":"TEST_SMTP_ASSENTE","tls":"none","allow_insecure":true}`,
	}
	for nome, cfg := range casi {
		t.Run(nome, func(t *testing.T) {
			if _, err := esegui(t, cfg, map[string]any{"alert": allarmeTipo}); err == nil {
				t.Fatal("config incompleta accettata")
			}
		})
	}
}

// TestNotifyEmailInvio verifica il dialogo SMTP contro un server finto: e' la
// parte con piu' dettagli facili da sbagliare (CRLF, punto a inizio riga,
// ordine dei comandi).
func TestNotifyEmailInvio(t *testing.T) {
	srv, fine := smtpFinto(t)
	defer srv.Close()

	host, porta, _ := net.SplitHostPort(srv.Addr().String())
	cfg := fmt.Sprintf(`{"channel":"email","smtp_host":%q,"smtp_port":%s,"tls":"none","allow_insecure":true,
		"from":"scanner@esempio.it","to":["ops@esempio.it","soc@esempio.it"],"subject":"Allarme perché sì"}`,
		host, porta)

	// Un sommario con una riga che inizia per punto: senza dot-stuffing
	// chiuderebbe il messaggio a meta'.
	a := map[string]any{}
	for k, v := range allarmeTipo {
		a[k] = v
	}
	a["summary"] = "riga uno\n.riga due"

	out, err := esegui(t, cfg, map[string]any{"alert": a})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if out.Data["sent"] != true || out.Data["channel"] != "email" {
		t.Errorf("uscite = %v", out.Data)
	}

	d := <-fine
	if d.da != "scanner@esempio.it" {
		t.Errorf("MAIL FROM = %q", d.da)
	}
	if len(d.a) != 2 || d.a[0] != "ops@esempio.it" || d.a[1] != "soc@esempio.it" {
		t.Errorf("RCPT TO = %v", d.a)
	}
	// L'oggetto con accenti va codificato MIME, non spedito grezzo.
	if !strings.Contains(d.corpo, "Subject: =?utf-8?") {
		t.Errorf("oggetto non codificato: %q", primaRiga(d.corpo, "Subject:"))
	}
	if !strings.Contains(d.corpo, "Content-Type: text/plain; charset=utf-8") {
		t.Errorf("charset mancante nelle intestazioni")
	}
	// Dopo il de-stuffing del server la riga deve tornare con UN punto solo.
	if !strings.Contains(d.corpo, "\r\n.riga due\r\n") {
		t.Errorf("dot-stuffing sbagliato, corpo:\n%s", d.corpo)
	}
	if !strings.Contains(d.corpo, "impronta: abc123") {
		t.Errorf("impronta assente dal messaggio")
	}
}

func primaRiga(s, prefisso string) string {
	for _, r := range strings.Split(s, "\r\n") {
		if strings.HasPrefix(r, prefisso) {
			return r
		}
	}
	return ""
}

type consegnaSMTP struct {
	da    string
	a     []string
	corpo string
}

// smtpFinto e' un server SMTP minimo: accetta una consegna e la riporta sul
// canale. Non parla TLS — il test usa tls=none con allow_insecure.
func smtpFinto(t *testing.T) (net.Listener, <-chan consegnaSMTP) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	ch := make(chan consegnaSMTP, 1)
	var once sync.Once
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		r := bufio.NewReader(conn)
		w := bufio.NewWriter(conn)
		scrivi := func(s string) { w.WriteString(s + "\r\n"); w.Flush() }
		scrivi("220 finto ESMTP")

		var d consegnaSMTP
		for {
			riga, err := r.ReadString('\n')
			if err != nil {
				return
			}
			cmd := strings.TrimSpace(riga)
			up := strings.ToUpper(cmd)
			switch {
			case strings.HasPrefix(up, "EHLO"), strings.HasPrefix(up, "HELO"):
				// Nessuna estensione annunciata: niente STARTTLS, niente AUTH.
				scrivi("250 finto")
			case strings.HasPrefix(up, "MAIL FROM:"):
				d.da = ripulisciIndirizzo(cmd[len("MAIL FROM:"):])
				scrivi("250 ok")
			case strings.HasPrefix(up, "RCPT TO:"):
				d.a = append(d.a, ripulisciIndirizzo(cmd[len("RCPT TO:"):]))
				scrivi("250 ok")
			case up == "DATA":
				scrivi("354 vai")
				var b strings.Builder
				for {
					l, err := r.ReadString('\n')
					if err != nil {
						return
					}
					if l == ".\r\n" {
						break
					}
					// De-stuffing, come farebbe un server vero.
					b.WriteString(strings.TrimPrefix(l, "."))
				}
				d.corpo = b.String()
				scrivi("250 accettato")
			case up == "QUIT":
				scrivi("221 ciao")
				once.Do(func() { ch <- d })
				return
			default:
				scrivi("250 ok")
			}
		}
	}()
	return ln, ch
}

func ripulisciIndirizzo(s string) string {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, "<")
	if i := strings.Index(s, ">"); i >= 0 {
		s = s[:i]
	}
	return s
}
