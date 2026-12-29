package detectengine

import (
	"net/http"
	"testing"
)

// esitiBuiltin valuta una risposta con il ruleset incorporato.
func esitiBuiltin(t *testing.T, r Risposta) []Esito {
	t.Helper()
	m, err := Builtin()
	if err != nil {
		t.Fatalf("Builtin: %v", err)
	}
	return m.Valuta(r)
}

func TestRegolaXPoweredBy(t *testing.T) {
	r := Risposta{Stato: 200, Header: http.Header{"X-Powered-By": {"PHP/8.1.2"}}}
	e := esitoPer(esitiBuiltin(t, r), "x-powered-by-header")
	if e == nil {
		t.Fatal("x-powered-by-header non ha combaciato")
	}
	if e.Versione != "8.1.2" {
		t.Fatalf("versione = %q", e.Versione)
	}
}

func TestRegolaXPoweredBySenzaVersione(t *testing.T) {
	// "Express" non ha versione: la regola (regex di versione) non deve scattare.
	r := Risposta{Stato: 200, Header: http.Header{"X-Powered-By": {"Express"}}}
	if esitoPer(esitiBuiltin(t, r), "x-powered-by-header") != nil {
		t.Fatal("senza versione non deve combaciare")
	}
}

func TestRegolaAspNetVersione(t *testing.T) {
	r := Risposta{Stato: 200, Header: http.Header{"X-Aspnet-Version": {"4.0.30319"}}}
	e := esitoPer(esitiBuiltin(t, r), "aspnet-version-header")
	if e == nil {
		t.Fatal("aspnet-version-header non ha combaciato")
	}
	if e.Versione != "4.0.30319" {
		t.Fatalf("versione = %q", e.Versione)
	}
}

func TestRegolaWordpressGenerator(t *testing.T) {
	body := `<head><meta name="generator" content="WordPress 6.4.2" /></head>`
	r := Risposta{Stato: 200, Corpo: []byte(body)}
	e := esitoPer(esitiBuiltin(t, r), "wordpress-generator")
	if e == nil {
		t.Fatal("wordpress-generator non ha combaciato")
	}
	if e.Versione != "6.4.2" {
		t.Fatalf("versione = %q", e.Versione)
	}
}

func TestRegolaLaravelDebug(t *testing.T) {
	r := Risposta{Stato: 500, Corpo: []byte("Whoops, looks like something went wrong.")}
	if esitoPer(esitiBuiltin(t, r), "laravel-debug-page") == nil {
		t.Fatal("laravel-debug-page non ha combaciato")
	}
	// Con stato 200 la pagina di debug non deve scattare (gating sullo stato).
	r.Stato = 200
	if esitoPer(esitiBuiltin(t, r), "laravel-debug-page") != nil {
		t.Fatal("stato 200 non deve far scattare la regola di debug (stato 500)")
	}
}

func TestRegolaChiavePrivata(t *testing.T) {
	r := Risposta{Stato: 200, Corpo: []byte("-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA...\n")}
	if esitoPer(esitiBuiltin(t, r), "exposed-private-key") == nil {
		t.Fatal("exposed-private-key non ha combaciato")
	}
}

func TestRegolaDumpSQL(t *testing.T) {
	body := "-- MySQL dump\nCREATE TABLE utenti (id int);\nINSERT INTO utenti VALUES (1);\n"
	r := Risposta{Stato: 200, Corpo: []byte(body)}
	if esitoPer(esitiBuiltin(t, r), "exposed-sql-dump") == nil {
		t.Fatal("exposed-sql-dump non ha combaciato")
	}
	// Solo CREATE TABLE senza istruzioni di dump: l'AND non deve scattare.
	r.Corpo = []byte("CREATE TABLE x (id int);")
	if esitoPer(esitiBuiltin(t, r), "exposed-sql-dump") != nil {
		t.Fatal("senza la seconda condizione non deve combaciare (AND)")
	}
}

func TestRegolaErrorePHP(t *testing.T) {
	r := Risposta{Stato: 200, Corpo: []byte("<br /><b>Fatal error</b>: in /var/www/app.php on line 42")}
	if esitoPer(esitiBuiltin(t, r), "php-error-exposed") == nil {
		t.Fatal("php-error-exposed non ha combaciato")
	}
}

func TestRegolaHtpasswd(t *testing.T) {
	r := Risposta{Stato: 200, Corpo: []byte("admin:$apr1$abcd1234$ZZZZZZZZZZZZZZZZZZZZZ.\n")}
	if esitoPer(esitiBuiltin(t, r), "exposed-htpasswd") == nil {
		t.Fatal("exposed-htpasswd non ha combaciato")
	}
}

func TestRegolaWpConfig(t *testing.T) {
	r := Risposta{Stato: 200, Corpo: []byte("<?php\ndefine( 'DB_PASSWORD', 's3gr3t0' );\n")}
	if esitoPer(esitiBuiltin(t, r), "exposed-wp-config") == nil {
		t.Fatal("exposed-wp-config non ha combaciato")
	}
	// Senza DB_PASSWORD il pre-filtro a parole ferma la regola.
	no := Risposta{Stato: 200, Corpo: []byte("<?php define('DB_HOST','localhost');")}
	if esitoPer(esitiBuiltin(t, no), "exposed-wp-config") != nil {
		t.Fatal("exposed-wp-config falso positivo senza DB_PASSWORD")
	}
}

func TestRegolaAwsCredentials(t *testing.T) {
	body := "[default]\naws_access_key_id = AKIA...\naws_secret_access_key = abcd/EFGH\n"
	r := Risposta{Stato: 200, Corpo: []byte(body)}
	if esitoPer(esitiBuiltin(t, r), "exposed-aws-credentials") == nil {
		t.Fatal("exposed-aws-credentials non ha combaciato")
	}
}

func TestRegolaDjangoDebug(t *testing.T) {
	body := "<h1>Page not found</h1><p>You're seeing this error because you have DEBUG = True in your Django settings.</p>"
	r := Risposta{Stato: 500, Corpo: []byte(body)}
	if esitoPer(esitiBuiltin(t, r), "django-debug-page") == nil {
		t.Fatal("django-debug-page non ha combaciato")
	}
	// Con stato 200 non deve scattare (gating sullo stato 500).
	r.Stato = 200
	if esitoPer(esitiBuiltin(t, r), "django-debug-page") != nil {
		t.Fatal("stato 200 non deve far scattare la pagina di debug Django")
	}
}

func TestRegolaSymfonyProfiler(t *testing.T) {
	r := Risposta{Stato: 200, Header: http.Header{"X-Debug-Token-Link": {"http://ex.test/_profiler/abc123"}}}
	if esitoPer(esitiBuiltin(t, r), "symfony-profiler-exposed") == nil {
		t.Fatal("symfony-profiler-exposed non ha combaciato")
	}
	// Senza l'header non deve scattare.
	no := Risposta{Stato: 200, Header: http.Header{"Server": {"nginx"}}}
	if esitoPer(esitiBuiltin(t, no), "symfony-profiler-exposed") != nil {
		t.Fatal("symfony-profiler-exposed falso positivo senza header")
	}
}

func TestRegolaDsStore(t *testing.T) {
	r := Risposta{Stato: 200, Corpo: []byte("\x00\x00\x00\x01Bud1\x00\x00\x00\x00")}
	if esitoPer(esitiBuiltin(t, r), "exposed-ds-store") == nil {
		t.Fatal("exposed-ds-store non ha combaciato")
	}
}

func TestRegolaCorsWildcardCredenziali(t *testing.T) {
	r := Risposta{Stato: 200, Header: http.Header{
		"Access-Control-Allow-Origin":      {"*"},
		"Access-Control-Allow-Credentials": {"true"},
	}}
	if esitoPer(esitiBuiltin(t, r), "cors-wildcard-credentials") == nil {
		t.Fatal("cors-wildcard-credentials non ha combaciato")
	}
	// Solo origin * senza credenziali: l'AND fra i due header non deve scattare.
	no := Risposta{Stato: 200, Header: http.Header{"Access-Control-Allow-Origin": {"*"}}}
	if esitoPer(esitiBuiltin(t, no), "cors-wildcard-credentials") != nil {
		t.Fatal("senza Allow-Credentials non deve combaciare (AND fra header)")
	}
}
