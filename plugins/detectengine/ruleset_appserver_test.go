package detectengine

import "testing"

// Regole su artefatti di application server / toolchain: heap dump Spring Boot,
// endpoint actuator/env e .npmrc con token. Separate dalle altre "extra" per
// tenere i file di test sotto le 200 righe.

func TestRegolaActuatorHeapdump(t *testing.T) {
	r := Risposta{Stato: 200, Corpo: []byte("JAVA PROFILE 1.0.2\x00\x00\x00\x00\x08")}
	if esitoPer(esitiBuiltin(t, r), "actuator-heapdump") == nil {
		t.Fatal("actuator-heapdump non ha combaciato")
	}
	// Il magic deve stare all'inizio: non deve scattare se compare piu' avanti.
	no := Risposta{Stato: 200, Corpo: []byte("prefisso JAVA PROFILE 1.0.2")}
	if esitoPer(esitiBuiltin(t, no), "actuator-heapdump") != nil {
		t.Fatal("actuator-heapdump falso positivo: magic non all'inizio")
	}
}

func TestRegolaSpringActuatorEnv(t *testing.T) {
	body := `{"activeProfiles":["prod"],"propertySources":[{"name":"systemEnvironment"}]}`
	r := Risposta{Stato: 200, Corpo: []byte(body)}
	if esitoPer(esitiBuiltin(t, r), "spring-actuator-env") == nil {
		t.Fatal("spring-actuator-env non ha combaciato")
	}
}

func TestRegolaNpmrc(t *testing.T) {
	r := Risposta{Stato: 200, Corpo: []byte("//registry.npmjs.org/:_authToken=npm_abcd1234\n")}
	if esitoPer(esitiBuiltin(t, r), "exposed-npmrc") == nil {
		t.Fatal("exposed-npmrc non ha combaciato")
	}
	// Senza valore dopo l'uguale non deve scattare.
	no := Risposta{Stato: 200, Corpo: []byte("_authToken=\n")}
	if esitoPer(esitiBuiltin(t, no), "exposed-npmrc") != nil {
		t.Fatal("exposed-npmrc falso positivo senza valore del token")
	}
}
