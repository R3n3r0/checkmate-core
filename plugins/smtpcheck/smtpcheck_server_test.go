package main

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

// serverFinto e' un server SMTP in-process e scriptato. Registra i comandi
// ricevuti, per verificare che il plugin non mandi mai DATA e chiuda sempre
// con RSET e QUIT.
type serverFinto struct {
	banner      string   // riga completa, es. "220 mx ESMTP Postfix"
	ehlo        []string // righe dopo il saluto; nil = EHLO rifiutato con 502
	ehloTLS     []string // estensioni dopo STARTTLS
	starttls    bool     // risponde 220 a STARTTLS e fa l'handshake
	tlsRotto    bool     // risponde 220 a STARTTLS ma poi chiude
	vrfy        string   // risposta a VRFY; vuota = "502 5.5.1 VRFY disabilitato"
	mail, rcpt  string   // risposte a MAIL e RCPT; vuote = 250
	chiudiPrima bool     // chiude subito senza banner
	silenzio    bool     // accetta e non manda nulla

	mu       sync.Mutex
	comandi  []string
	connessi int
}

func (s *serverFinto) registra(c string) {
	s.mu.Lock()
	s.comandi = append(s.comandi, c)
	s.mu.Unlock()
}

func (s *serverFinto) visti() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.comandi...)
}

func (s *serverFinto) numConnessi() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.connessi
}

func certificato(t *testing.T, scade time.Time) tls.Certificate {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "mx.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: scade, DNSNames: []string{"mx.test"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}
}

func avvia(t *testing.T, s *serverFinto) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	cert := certificato(t, time.Date(2031, 1, 2, 0, 0, 0, 0, time.UTC))
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			s.mu.Lock()
			s.connessi++
			s.mu.Unlock()
			go s.servi(c, cert)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func (s *serverFinto) servi(c net.Conn, cert tls.Certificate) {
	defer func() { c.Close() }()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	if s.chiudiPrima {
		return
	}
	if s.silenzio {
		io.Copy(io.Discard, c)
		return
	}
	io.WriteString(c, s.banner+"\r\n")
	r := bufio.NewReader(c)
	tlsAttivo := false
	for {
		riga, err := r.ReadString('\n')
		if err != nil {
			return
		}
		riga = strings.TrimRight(riga, "\r\n")
		s.registra(riga)
		verbo := strings.ToUpper(strings.Fields(riga + " x")[0])
		switch verbo {
		case "EHLO":
			ext := s.ehlo
			if tlsAttivo {
				ext = s.ehloTLS
			}
			if ext == nil {
				io.WriteString(c, "502 5.5.2 EHLO non gestito\r\n")
				continue
			}
			righe := append([]string{"mx.test ciao"}, ext...)
			for i, e := range righe {
				sep := "-"
				if i == len(righe)-1 {
					sep = " "
				}
				io.WriteString(c, "250"+sep+e+"\r\n")
			}
		case "HELO":
			io.WriteString(c, "250 mx.test\r\n")
		case "VRFY":
			io.WriteString(c, nonVuoto(s.vrfy, "502 5.5.1 VRFY disabilitato")+"\r\n")
		case "STARTTLS":
			if !s.starttls && !s.tlsRotto {
				io.WriteString(c, "454 4.7.0 TLS non disponibile\r\n")
				continue
			}
			io.WriteString(c, "220 2.0.0 pronto\r\n")
			if s.tlsRotto {
				return
			}
			tc := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{cert}})
			if err := tc.Handshake(); err != nil {
				return
			}
			c = tc
			r = bufio.NewReader(tc)
			tlsAttivo = true
		case "MAIL":
			io.WriteString(c, nonVuoto(s.mail, "250 2.1.0 Ok")+"\r\n")
		case "RCPT":
			io.WriteString(c, nonVuoto(s.rcpt, "250 2.1.5 Ok")+"\r\n")
		case "RSET":
			io.WriteString(c, "250 2.0.0 Ok\r\n")
		case "DATA":
			io.WriteString(c, "354 vai\r\n")
		case "QUIT":
			io.WriteString(c, "221 2.0.0 ciao\r\n")
			return
		default:
			io.WriteString(c, "500 5.5.2 comando sconosciuto\r\n")
		}
	}
}
