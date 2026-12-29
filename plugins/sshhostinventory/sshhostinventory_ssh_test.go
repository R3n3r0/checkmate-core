package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"go-va-continous-scanner/plugincontract"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

// --- connessione vera su loopback ---

// serverSSH e' un server SSH sul loopback che accetta una password e
// risponde ai comandi con le uscite di un esecutoreFinto.
type serverSSH struct {
	chiave   ssh.Signer
	password string
	ex       *esecutoreFinto
	mu       sync.Mutex
	viste    []string
}

func nuovoServer(t *testing.T, password string, ex *esecutoreFinto) (*serverSSH, int) {
	t.Helper()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	srv := &serverSSH{chiave: s, password: password, ex: ex}
	cfg := &ssh.ServerConfig{
		PasswordCallback: func(_ ssh.ConnMetadata, pw []byte) (*ssh.Permissions, error) {
			if string(pw) == srv.password {
				return nil, nil
			}
			return nil, fmt.Errorf("no")
		},
	}
	cfg.AddHostKey(s)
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
			go srv.servi(c, cfg)
		}
	}()
	return srv, ln.Addr().(*net.TCPAddr).Port
}

func (s *serverSSH) servi(c net.Conn, cfg *ssh.ServerConfig) {
	_, canali, richieste, err := ssh.NewServerConn(c, cfg)
	if err != nil {
		c.Close()
		return
	}
	go ssh.DiscardRequests(richieste)
	for nc := range canali {
		if nc.ChannelType() != "session" {
			nc.Reject(ssh.UnknownChannelType, "")
			continue
		}
		ch, reqs, err := nc.Accept()
		if err != nil {
			continue
		}
		go func() {
			defer ch.Close()
			for r := range reqs {
				if r.Type != "exec" {
					r.Reply(false, nil)
					continue
				}
				n := binary.BigEndian.Uint32(r.Payload)
				cmd := string(r.Payload[4 : 4+n])
				r.Reply(true, nil)
				s.mu.Lock()
				s.viste = append(s.viste, cmd)
				s.mu.Unlock()
				e, _ := s.ex.Esegui(context.Background(), strings.TrimPrefix(cmd, prefisso), 0)
				ch.Write(e.Uscita)
				st := make([]byte, 4)
				binary.BigEndian.PutUint32(st, uint32(e.Stato))
				ch.SendRequest("exit-status", false, st)
				return
			}
		}()
	}
}

func TestExecuteSSH(t *testing.T) {
	fissaOra(t, "2026-11-27")
	srv, porta := nuovoServer(t, "pw-vera-123", debianFinto())
	kh := "[127.0.0.1]:" + strconv.Itoa(porta) + " " + strings.TrimSpace(string(ssh.MarshalAuthorizedKey(srv.chiave.PublicKey())))
	t.Setenv("T_SSH_PW", "pw-vera-123")
	raw, _ := json.Marshal(map[string]any{
		"host": "127.0.0.1", "port": porta, "user": "inventory", "password_env": "T_SSH_PW",
		"known_hosts": kh, "sudo": true, "eol_source": "embedded",
	})
	out, err := sshhostinventory{}.Execute(context.Background(), plugincontract.Input{Config: raw})
	if err != nil {
		t.Fatal(err)
	}
	fs, ok := out.Data[plugincontract.FindingsPort].([]any)
	if !ok || len(fs) != 5 {
		t.Fatalf("findings %v", out.Data[plugincontract.FindingsPort])
	}
	if l, _ := out.Data["listening"].([]int); len(l) != 2 {
		t.Fatalf("listening %v", out.Data["listening"])
	}
	tutto, _ := json.Marshal(out)
	if strings.Contains(string(tutto), "pw-vera-123") {
		t.Fatal("la password compare nell'uscita")
	}
	for _, c := range srv.viste {
		if !strings.HasPrefix(c, prefisso) {
			t.Errorf("comando senza prefisso di lingua: %q", c)
		}
	}
}

func TestChiaveHostDiversa(t *testing.T) {
	srv, porta := nuovoServer(t, "pw", debianFinto())
	_ = srv
	_, altra, _ := ed25519.GenerateKey(rand.Reader)
	as, _ := ssh.NewSignerFromKey(altra)
	kh := "[127.0.0.1]:" + strconv.Itoa(porta) + " " + strings.TrimSpace(string(ssh.MarshalAuthorizedKey(as.PublicKey())))
	t.Setenv("T_SSH_PW", "pw-segreta-xyz")
	raw, _ := json.Marshal(map[string]any{"host": "127.0.0.1", "port": porta, "user": "inventory", "password_env": "T_SSH_PW", "known_hosts": kh})
	_, err := sshhostinventory{}.Execute(context.Background(), plugincontract.Input{Config: raw})
	if err == nil || !strings.Contains(err.Error(), "chiave host") {
		t.Fatalf("attesa la verifica della chiave host fallita, ho %v", err)
	}
	if strings.Contains(err.Error(), "pw-segreta-xyz") {
		t.Fatal("la password compare nell'errore")
	}
}

func TestPasswordSbagliata(t *testing.T) {
	srv, porta := nuovoServer(t, "giusta", debianFinto())
	t.Setenv("T_SSH_PW", "sbagliata-123")
	raw, _ := json.Marshal(map[string]any{"host": "127.0.0.1", "port": porta, "user": "inventory", "password_env": "T_SSH_PW",
		"host_key_fingerprints": []string{ssh.FingerprintSHA256(srv.chiave.PublicKey())}})
	_, err := sshhostinventory{}.Execute(context.Background(), plugincontract.Input{Config: raw})
	if err == nil || !strings.Contains(err.Error(), "autenticazione rifiutata") || strings.Contains(err.Error(), "sbagliata-123") {
		t.Fatalf("errore %v", err)
	}
}

func TestKnownHostsHashed(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	s, _ := ssh.NewSignerFromKey(priv)
	riga := knownHostsHash("web01.example.com", s.PublicKey())
	voci, err := parseKnownHosts(riga)
	if err != nil {
		t.Fatal(err)
	}
	a := &chiaviAttese{voci: voci}
	if err := a.verifica("web01.example.com", 22)("", nil, s.PublicKey()); err != nil {
		t.Fatalf("hashed non riconosciuta: %v", err)
	}
	if err := a.verifica("web02.example.com", 22)("", nil, s.PublicKey()); err == nil {
		t.Fatal("chiave accettata per un altro host")
	}
}

// knownHostsHash scrive una riga hashed come ssh-keygen -H.
func knownHostsHash(host string, k ssh.PublicKey) string {
	return knownhosts.HashHostname(host) + " " + strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k)))
}
