package config

import (
	"os"
	"testing"
)

func TestHostLoopback(t *testing.T) {
	casi := []struct {
		host string
		vuoi bool
	}{
		{"", true},                    // vuoto: socket locale o default del driver
		{"localhost", true},           //
		{"127.0.0.1", true},           //
		{"127.0.0.53", true},          // tutto 127.0.0.0/8 è loopback
		{"::1", true},                 //
		{"/var/run/postgresql", true}, // socket Unix di Postgres
		{"  localhost  ", true},       // spazi attorno
		{"postgres", false},           // nome di servizio in una rete docker
		{"db.interno.example", false}, // host DNS remoto
		{"10.0.0.5", false},           // IP privato ma non di loopback
		{"203.0.113.9", false},        // IP pubblico
	}
	for _, c := range casi {
		if got := hostLoopback(c.host); got != c.vuoi {
			t.Errorf("hostLoopback(%q) = %v, atteso %v", c.host, got, c.vuoi)
		}
	}
}

func TestDataDirSuCWD(t *testing.T) {
	vecchio := os.Getenv("DB_TYPE")
	t.Cleanup(func() { os.Setenv("DB_TYPE", vecchio) })

	casi := []struct {
		dbType string
		vuoi   bool
	}{
		{"POSTGRES", true},
		{"MYSQL", true},
		{"SQLITE", false},
		{"", false}, // default = SQLite
	}
	for _, c := range casi {
		os.Setenv("DB_TYPE", c.dbType)
		if got := DataDirSuCWD(); got != c.vuoi {
			t.Errorf("DataDirSuCWD() con DB_TYPE=%q = %v, atteso %v", c.dbType, got, c.vuoi)
		}
	}
}
