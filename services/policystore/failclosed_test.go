package policystore

import "testing"

func TestFailClosed(t *testing.T) {
	casi := []struct {
		val  string
		vuoi bool
	}{
		{"", false}, // default: fail-open, comportamento storico
		{"1", true},
		{"true", true},
		{"TRUE", true},
		{"yes", true},
		{"on", true},
		{"  on  ", true}, // spazi attorno
		{"0", false},
		{"false", false},
		{"off", false},
		{"qualcosa", false},
	}
	for _, c := range casi {
		getenv := func(k string) string {
			if k == EnvFailClosed {
				return c.val
			}
			return ""
		}
		if got := FailClosed(getenv); got != c.vuoi {
			t.Errorf("FailClosed con %s=%q = %v, atteso %v", EnvFailClosed, c.val, got, c.vuoi)
		}
	}
}
