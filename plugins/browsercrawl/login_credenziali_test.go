package main

import (
	"strings"
	"testing"

	"go-va-continous-scanner/plugins/segreti"
)

// Il gate del login: una credenziale va offerta SOLO se la variabile e'
// legata all'host di partenza (segreti.Legato). Un login verso un host non
// legato DEVE fallire, non «provarci comunque». Il valore del segreto non
// compare mai nell'errore.
func TestLoginGateHostBound(t *testing.T) {
	base, err := NormalizzaURL("https://app.example.com/", false)
	if err != nil {
		t.Fatal(err)
	}
	const valore = "password-super-segreta-12345"
	t.Setenv("LOGIN_PW", valore)

	// Nome legato a un ALTRO host: login negato.
	t.Setenv(segreti.EnvLegami, "LOGIN_PW@portale.altrocliente.example")
	_, err = preparaLogin(&loginConfig{PasswordEnv: "LOGIN_PW"}, base)
	if err == nil {
		t.Fatal("login verso un host non legato deve fallire")
	}
	if strings.Contains(err.Error(), valore) {
		t.Fatalf("il valore del segreto non deve comparire nell'errore: %v", err)
	}

	// Nome legato all'host di partenza: login ammesso.
	t.Setenv(segreti.EnvLegami, "LOGIN_PW@app.example.com")
	l, err := preparaLogin(&loginConfig{PasswordEnv: "LOGIN_PW"}, base)
	if err != nil {
		t.Fatalf("login legato all'host: %v", err)
	}
	if l == nil || !l.haCredenziali() || l.password != valore {
		t.Fatalf("credenziale non risolta: %+v", l)
	}
	if !contieneStr(l.segreti, valore) {
		t.Error("il valore della password va fra i segreti da oscurare")
	}

	// Il valore al posto del nome viene rifiutato (non e' un nome di variabile).
	if _, err := preparaLogin(&loginConfig{PasswordEnv: valore}, base); err == nil {
		t.Error("un valore al posto del nome di variabile va rifiutato")
	}
}

// La sessione consegnata e' legata all'host: un cookie per un dominio diverso
// si rifiuta; uno per l'host o per un dominio padre si accetta e il suo valore
// finisce fra i segreti da oscurare.
func TestSessioneHostBound(t *testing.T) {
	base, _ := NormalizzaURL("https://app.example.com/", false)
	t.Setenv(segreti.EnvLegami, "SESS@app.example.com")

	t.Setenv("SESS", `{"cookies":[{"name":"sid","value":"x","domain":"portale.altrocliente.example"}]}`)
	if _, err := preparaLogin(&loginConfig{SessionEnv: "SESS"}, base); err == nil {
		t.Fatal("un cookie per un dominio diverso dall'host va rifiutato")
	}

	t.Setenv("SESS", `{"cookies":[{"name":"sid","value":"tok-di-sessione","domain":".example.com","httpOnly":true}]}`)
	l, err := preparaLogin(&loginConfig{SessionEnv: "SESS"}, base)
	if err != nil {
		t.Fatalf("sessione legata all'host: %v", err)
	}
	if len(l.cookies) != 1 || l.cookies[0].Nome != "sid" {
		t.Fatalf("cookie non caricato: %+v", l.cookies)
	}
	if !contieneStr(l.segreti, "tok-di-sessione") {
		t.Error("il valore del cookie va fra i segreti da oscurare")
	}

	// Host non legato: negato comunque.
	t.Setenv(segreti.EnvLegami, "SESS@portale.altrocliente.example")
	if _, err := preparaLogin(&loginConfig{SessionEnv: "SESS"}, base); err == nil {
		t.Fatal("sessione verso host non legato deve fallire")
	}
}

// Il token di bypass e' host-bound e si presenta soltanto; proxy-authorization
// (la credenziale del proxy netguard) non puo' essere l'header di bypass.
func TestBypassHeaderHostBound(t *testing.T) {
	base, _ := NormalizzaURL("https://app.example.com/", false)
	t.Setenv("BYP", "token-di-bypass")
	t.Setenv(segreti.EnvLegami, "BYP@app.example.com")

	if _, err := preparaLogin(&loginConfig{BypassValueEnv: "BYP"}, base); err == nil {
		t.Error("bypass_value_env senza bypass_header va rifiutato")
	}
	if _, err := preparaLogin(&loginConfig{BypassHeader: "Proxy-Authorization", BypassValueEnv: "BYP"}, base); err == nil {
		t.Error("proxy-authorization non puo' essere l'header di bypass")
	}
	l, err := preparaLogin(&loginConfig{BypassHeader: "X-Bypass", BypassValueEnv: "BYP"}, base)
	if err != nil || !l.haBypass() || l.header != "X-Bypass" || l.valore != "token-di-bypass" {
		t.Fatalf("bypass non risolto: %+v err %v", l, err)
	}
	if !contieneStr(l.segreti, "token-di-bypass") {
		t.Error("il valore del bypass va fra i segreti da oscurare")
	}

	t.Setenv(segreti.EnvLegami, "BYP@portale.altrocliente.example")
	if _, err := preparaLogin(&loginConfig{BypassHeader: "X-Bypass", BypassValueEnv: "BYP"}, base); err == nil {
		t.Fatal("bypass verso host non legato deve fallire")
	}
}

func TestLoginVuoto(t *testing.T) {
	base, _ := NormalizzaURL("https://app.example.com/", false)
	l, err := preparaLogin(nil, base)
	if err != nil || l != nil {
		t.Fatalf("nessun login: l=%v err=%v", l, err)
	}
	l, err = preparaLogin(&loginConfig{}, base)
	if err != nil || l != nil {
		t.Fatalf("login vuoto: l=%v err=%v", l, err)
	}
}
