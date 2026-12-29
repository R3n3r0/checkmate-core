package main

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// TestKeygenNonSovrascrive verifica che keygen crei la privata con permessi
// 0600 e rifiuti di sovrascrivere una coppia di chiavi esistente.
func TestKeygenNonSovrascrive(t *testing.T) {
	out := filepath.Join(t.TempDir(), "chiave")

	if err := generateKeyPair(out); err != nil {
		t.Fatalf("prima generazione: %v", err)
	}
	info, err := os.Stat(out + ".key")
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("chiave privata con permessi %v, attesi 0600", info.Mode().Perm())
	}
	if _, err := readPrivateKey(out + ".key"); err != nil {
		t.Fatalf("chiave privata illeggibile: %v", err)
	}

	prima, _ := os.ReadFile(out + ".key")
	if err := generateKeyPair(out); err == nil {
		t.Fatal("la seconda generazione doveva rifiutare i file esistenti")
	}
	dopo, _ := os.ReadFile(out + ".key")
	if string(prima) != string(dopo) {
		t.Fatal("la chiave privata esistente è stata sovrascritta")
	}

	// Basta uno dei due file per rifiutare, e l'altro non va creato.
	solo := filepath.Join(t.TempDir(), "solo")
	if err := os.WriteFile(solo+".pub", []byte("x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := generateKeyPair(solo); err == nil {
		t.Fatal("un .pub esistente doveva bloccare la generazione")
	}
	if _, err := os.Stat(solo + ".key"); !os.IsNotExist(err) {
		t.Fatal("è stata creata una chiave privata orfana")
	}
}
