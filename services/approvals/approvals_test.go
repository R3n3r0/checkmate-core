package approvals

import (
	"errors"
	"strings"
	"testing"
	"time"

	"go-va-continous-scanner/model"
)

var chiaveProva = []byte("0123456789abcdef0123456789abcdef")

func TestTokenFirmato(t *testing.T) {
	f := Firma{Chiave: chiaveProva}
	ora := time.Date(2026, 11, 26, 10, 0, 0, 0, time.UTC)
	scade := ora.Add(time.Hour)
	tok, err := f.Token(42, model.ApprovalApproved, scade, "nonce-di-prova")
	if err != nil {
		t.Fatal(err)
	}
	l, err := f.Verifica(tok, ora)
	if err != nil || l.id != 42 || l.decisione != model.ApprovalApproved || l.nonce != "nonce-di-prova" || !l.scade.Equal(scade) {
		t.Fatalf("token valido rifiutato: %#v %v", l, err)
	}

	// Ogni manomissione invalida la firma, con lo stesso errore.
	parti := strings.Split(tok, ".")
	manomessi := map[string]string{
		"decisione": strings.Join([]string{parti[0], "r", parti[2], parti[3], parti[4]}, "."),
		"id":        strings.Join([]string{"43", parti[1], parti[2], parti[3], parti[4]}, "."),
		"scadenza":  strings.Join([]string{parti[0], parti[1], "9999999999", parti[3], parti[4]}, "."),
		"nonce":     strings.Join([]string{parti[0], parti[1], parti[2], "altro", parti[4]}, "."),
		"firma":     tok[:len(tok)-2] + "AA",
		"vuoto":     "",
		"lungo":     strings.Repeat("a", maxToken+1),
		"pezzi":     "1.a.2",
	}
	for nome, m := range manomessi {
		if _, err := f.Verifica(m, ora); !errors.Is(err, ErrTokenNonValido) {
			t.Errorf("%s: token manomesso accettato (%v)", nome, err)
		}
	}
	// Un'altra chiave non lo riconosce.
	altra := Firma{Chiave: []byte("fedcba9876543210fedcba9876543210")}
	if _, err := altra.Verifica(tok, ora); !errors.Is(err, ErrTokenNonValido) {
		t.Error("token verificato con un'altra chiave")
	}
	// Scaduto: alla scadenza esatta non vale più.
	if _, err := f.Verifica(tok, scade); !errors.Is(err, ErrTokenNonValido) {
		t.Error("token scaduto accettato")
	}
	// Senza chiave non si firma né si verifica.
	if _, err := (Firma{}).Token(1, model.ApprovalApproved, scade, "n"); err == nil {
		t.Error("token firmato senza chiave")
	}
	if _, err := (Firma{}).Verifica(tok, ora); err == nil {
		t.Error("token verificato senza chiave")
	}
	if _, err := f.Token(1, model.ApprovalExpired, scade, "n"); err == nil {
		t.Error("solo approva e rifiuta si firmano")
	}
}

func TestNonce(t *testing.T) {
	n1, h1, err := nuovoNonce()
	if err != nil {
		t.Fatal(err)
	}
	n2, _, _ := nuovoNonce()
	if n1 == n2 || len(h1) != 64 {
		t.Fatalf("nonce ripetuto o hash di %d caratteri", len(h1))
	}
	if !nonceUguale(n1, h1) || nonceUguale(n2, h1) || nonceUguale("", h1) || nonceUguale(n1, "") {
		t.Fatal("confronto del nonce sbagliato")
	}
}
