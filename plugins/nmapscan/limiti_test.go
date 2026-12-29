package main

import (
	"context"
	"encoding/json"
	"errors"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"go-va-continous-scanner/plugincontract"
)

func TestArgomentiRifiutaBersagliTroppoAmpi(t *testing.T) {
	troppoAmpi := []string{
		"10.0.0.0/8", "10.0.0.0/15", "0.0.0.0/0", "esempio.it/8",
		"2001:db8::/64", "2001:db8::/111", "::/0",
		"0-255.0-255.0-255.0-255", "10.0-1.0-255.0-255", "10.-.-.-",
		"10.0.0-255.0/23", // range e CIDR insieme: 256 x 512
		"10.0.0.0/33", "2001:db8::/129",
	}
	for _, h := range troppoAmpi {
		if _, err := Argomenti(config{}, h); err == nil {
			t.Errorf("bersaglio %q accettato: doveva essere rifiutato", h)
		}
	}
	ammessi := []string{
		"10.0.0.0/16", "10.0.0.0/24", "10.0.0.1/32", "esempio.it/24",
		"2001:db8::/112", "fe80::1", "10.0.0-255.1-254", "10.0.0.1-5", "10.-.-.1",
		"srv-01.interno.lan", "a-b.c-d.e-f.g-h", "::1", "::ffff:10.0.0.1",
	}
	for _, h := range ammessi {
		if _, err := Argomenti(config{}, h); err != nil {
			t.Errorf("bersaglio %q rifiutato: %v", h, err)
		}
	}
}

func TestBufferLimitato(t *testing.T) {
	chiamate := 0
	b := &bufferLimitato{max: 10, alSuperamento: func() { chiamate++ }}
	if n, err := b.Write([]byte("0123456789")); n != 10 || err != nil {
		t.Fatalf("scrittura entro il limite: %d %v", n, err)
	}
	for i := 0; i < 2; i++ {
		if _, err := b.Write([]byte("x")); !errors.Is(err, errOutputTroppoGrande) {
			t.Fatalf("atteso errOutputTroppoGrande, ottenuto %v", err)
		}
	}
	if chiamate != 1 || !b.superato {
		t.Fatalf("alSuperamento chiamata %d volte, superato=%v", chiamate, b.superato)
	}

	s := &bufferLimitato{max: 4, scarta: true}
	if n, err := s.Write([]byte("abcdef")); n != 6 || err != nil || s.buf.String() != "abcd" {
		t.Fatalf("stderr: %d %v %q", n, err, s.buf.String())
	}
}

// Con un processo vero: un output senza fine viene interrotto al limite, e il
// processo terminato invece di restare appeso fino al timeout.
func TestEseguiLimitatoInterrompeIlProcesso(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("serve yes")
	}
	if _, err := exec.LookPath("yes"); err != nil {
		t.Skip("yes non disponibile")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	inizio := time.Now()
	_, _, err := eseguiLimitato(ctx, 1<<20, "yes")
	if !errors.Is(err, errOutputTroppoGrande) {
		t.Fatalf("atteso errOutputTroppoGrande, ottenuto %v", err)
	}
	if time.Since(inizio) > 10*time.Second {
		t.Fatalf("il processo non e' stato terminato al superamento del limite")
	}
}

func TestExecuteOutputTroppoGrande(t *testing.T) {
	originale := eseguiNmap
	eseguiNmap = func(context.Context, []string) ([]byte, []byte, error) {
		return nil, nil, errOutputTroppoGrande
	}
	defer func() { eseguiNmap = originale }()

	_, err := nmapscan{}.Execute(context.Background(), plugincontract.Input{Config: json.RawMessage(`{"host":"10.0.0.0/16"}`)})
	if !errors.Is(err, errOutputTroppoGrande) || strings.Contains(err.Error(), "non eseguito") {
		t.Fatalf("errore poco chiaro: %v", err)
	}
}

// TestArgomentiIPv6 verifica che un bersaglio IPv6 porti -6, e che un "-"
// iniziale resti impossibile anche con la nuova eccezione per ":".
func TestArgomentiIPv6(t *testing.T) {
	args, err := Argomenti(config{}, "::1")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(args, "-6") {
		t.Errorf("::1 senza -6: %v", args)
	}
	args, _ = Argomenti(config{}, "10.0.0.1")
	if slices.Contains(args, "-6") {
		t.Errorf("IPv4 con -6: %v", args)
	}
	for _, h := range []string{"-oN/tmp/x", ":-oN", "::1 -oN x"} {
		if _, err := Argomenti(config{}, h); err == nil {
			t.Errorf("bersaglio %q accettato", h)
		}
	}
}
