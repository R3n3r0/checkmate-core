package main

import (
	"context"
	"encoding/json"
	"testing"
	"time"
)

// --- fixture ---

const osDebian10 = `PRETTY_NAME="Debian GNU/Linux 10 (buster)"
NAME="Debian GNU/Linux"
VERSION_ID="10"
VERSION="10 (buster)"
ID=debian
`

const osUbuntu = `NAME="Ubuntu"
VERSION="22.04.4 LTS (Jammy Jellyfish)"
ID=ubuntu
ID_LIKE=debian
PRETTY_NAME="Ubuntu 22.04.4 LTS"
VERSION_ID="22.04"
`

const osRocky = `NAME="Rocky Linux"
VERSION="9.4 (Blue Onyx)"
ID="rocky"
ID_LIKE="rhel centos fedora"
VERSION_ID="9.4"
PRETTY_NAME="Rocky Linux 9.4 (Blue Onyx)"
`

const dpkgUscita = "openssl\t1.1.1n-0+deb10u6\t\t\tamd64\tii \n" +
	"libssl1.1\t1.1.1n-0+deb10u6\topenssl\t1.1.1n-0+deb10u6\tamd64\tii \n" +
	"vecchio\t1.0\t\t\tamd64\trc \n"

const ssUscita = `tcp   LISTEN 0      128          0.0.0.0:22        0.0.0.0:*
tcp   LISTEN 0      128        127.0.0.1:5432      0.0.0.0:*
tcp   LISTEN 0      511             [::]:443          [::]:*
udp   UNCONN 0      0          127.0.0.53%lo:53      0.0.0.0:*
`

const aptUscita = `NOTE: This is only a simulation!
Inst openssl [1.1.1n-0+deb10u5] (1.1.1n-0+deb10u6 Debian-Security:10/oldstable [amd64])
Inst tzdata [2021a-0+deb10u1] (2024a-0+deb10u1 Debian:10.13/oldstable [all])
Conf openssl (1.1.1n-0+deb10u6 Debian-Security:10/oldstable [amd64])
`

const sshdUscita = `port 22
permitrootlogin yes
passwordauthentication yes
permitemptypasswords no
x11forwarding no
maxauthtries 6
hostkey /etc/ssh/ssh_host_rsa_key
hostkey /etc/ssh/ssh_host_ed25519_key
`

// esecutoreFinto risponde ai comandi con uscite fisse; un comando non
// previsto esce con 127, come una shell per un programma che non c'e'.
type esecutoreFinto struct {
	risposte map[string]Esito
	errori   map[string]error
	eseguiti []string
}

func (e *esecutoreFinto) Esegui(_ context.Context, cmd string, _ int) (Esito, error) {
	e.eseguiti = append(e.eseguiti, cmd)
	if err, ok := e.errori[cmd]; ok {
		return Esito{}, err
	}
	if r, ok := e.risposte[cmd]; ok {
		return r, nil
	}
	return Esito{Stato: statoNonTrovato}, nil
}

func ok(s string) Esito { return Esito{Uscita: []byte(s)} }

func opzioniTest(t *testing.T, raw string) opzioni {
	t.Helper()
	cfg, err := leggiConfig(json.RawMessage(raw))
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("T_PW", "segreto-di-prova")
	o, err := preparaOpzioni(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return o
}

const cfgBase = `{"user":"inventory","password_env":"T_PW","host_key_fingerprints":["SHA256:OI2JPrrTzKPRMkpK6QWOgtMKFpSVO98S/tJkxjhip6c"]`

func fissaOra(t *testing.T, s string) {
	t.Helper()
	ora, _ := time.Parse("2006-01-02", s)
	prima := adesso
	adesso = func() time.Time { return ora }
	t.Cleanup(func() { adesso = prima })
}
