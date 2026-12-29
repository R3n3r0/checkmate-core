package main

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

// serverFinto e' un server FTP in-process e scriptato. Registra i comandi
// ricevuti per verificare che il plugin non scarichi ne' scriva nulla.
type serverFinto struct {
	banner    []string // righe del saluto, gia' con codice
	feat      []string // righe di FEAT fra "211-" e "211 End"; nil = 502
	authTLS   string   // risposta ad AUTH TLS; vuota = 500
	anonimo   bool     // accetta USER anonymous / PASS
	soloPASV  bool     // rifiuta EPSV
	pasvIP    string   // indirizzo dichiarato in PASV (default 127.0.0.1)
	voci      int      // righe del LIST
	silenzio  bool
	senzaFine bool // dopo il LIST non manda 226

	mu      sync.Mutex
	comandi []string
	pass    string
}

func (s *serverFinto) registra(c string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.comandi = append(s.comandi, c)
	if strings.HasPrefix(c, "PASS ") {
		s.pass = c[5:]
	}
}

func (s *serverFinto) visti() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.comandi...)
}

func (s *serverFinto) password() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.pass
}

func avvia(t *testing.T, s *serverFinto) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go s.servi(t, c)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func (s *serverFinto) servi(t *testing.T, c net.Conn) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	if s.silenzio {
		io.Copy(io.Discard, c)
		return
	}
	for _, b := range s.banner {
		io.WriteString(c, b+"\r\n")
	}
	r := bufio.NewReader(c)
	scrivi := func(l string) { io.WriteString(c, l+"\r\n") }
	var dati net.Listener
	defer func() {
		if dati != nil {
			dati.Close()
		}
	}()
	logged := false
	for {
		riga, err := r.ReadString('\n')
		if err != nil {
			return
		}
		riga = strings.TrimRight(riga, "\r\n")
		s.registra(riga)
		verbo := strings.ToUpper(strings.Fields(riga + " x")[0])
		switch verbo {
		case "FEAT":
			if s.feat == nil {
				scrivi("502 FEAT non implementato")
				continue
			}
			scrivi("211-Funzionalita':")
			for _, f := range s.feat {
				scrivi(" " + f)
			}
			scrivi("211 End")
		case "AUTH":
			scrivi(nonVuoto(s.authTLS, "500 AUTH non capito"))
			if strings.HasPrefix(s.authTLS, "234") {
				return
			}
		case "USER":
			if s.anonimo {
				scrivi("331 Inviare la password")
			} else {
				scrivi("530 Accesso anonimo non consentito")
			}
		case "PASS":
			logged = s.anonimo
			if logged {
				scrivi("230 Login riuscito")
			} else {
				scrivi("530 Login fallito")
			}
		case "PWD":
			scrivi(`257 "/pub" e' la cartella corrente`)
		case "EPSV", "PASV":
			if !logged {
				scrivi("530 Prima il login")
				continue
			}
			if verbo == "EPSV" && s.soloPASV {
				scrivi("500 EPSV non capito")
				continue
			}
			dati, _ = net.Listen("tcp", "127.0.0.1:0")
			p := dati.Addr().(*net.TCPAddr).Port
			if verbo == "EPSV" {
				scrivi(fmt.Sprintf("229 Modalita' passiva estesa (|||%d|)", p))
			} else {
				ip := strings.ReplaceAll(nonVuoto(s.pasvIP, "127.0.0.1"), ".", ",")
				scrivi(fmt.Sprintf("227 Modalita' passiva (%s,%d,%d).", ip, p/256, p%256))
			}
		case "LIST":
			if dati == nil {
				scrivi("425 Nessuna connessione dati")
				continue
			}
			scrivi("150 Ecco l'elenco")
			dc, err := dati.Accept()
			if err != nil {
				return
			}
			for i := 0; i < s.voci; i++ {
				if _, err := fmt.Fprintf(dc, "-rw-r--r--    1 0  0  42 Jan 01 2030 file%03d.txt\r\n", i); err != nil {
					break
				}
			}
			dc.Close()
			if !s.senzaFine {
				scrivi("226 Fatto")
			}
		case "QUIT":
			scrivi("221 Ciao")
			return
		default:
			scrivi("502 Comando non implementato")
		}
	}
}
