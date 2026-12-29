package pluginhost

import (
	"testing"

	"go-va-continous-scanner/plugincontract"
)

// Questi test sono puri: verificano la logica di decisione della modalità e la
// lettura del flag, senza privilegi né rete. Girano su macOS come su Linux. Il
// confinamento reale (netns, lo, DNS) si prova solo in Linux/Docker (vedi i
// test dietro build tag linux).

func TestRisolviNetnsMode(t *testing.T) {
	nonRaw := plugincontract.Manifest{Name: "http"}
	raw := plugincontract.Manifest{Name: "nmap-scan", RawNetwork: true}

	casi := []struct {
		nome     string
		globale  bool
		man      plugincontract.Manifest
		override string
		voluto   NetnsMode
	}{
		// Flag spento: sempre off, qualunque manifest/override.
		{"flag off, non-raw", false, nonRaw, "", NetnsOff},
		{"flag off, raw", false, raw, "", NetnsOff},
		{"flag off, raw, override proxy", false, raw, "proxy", NetnsOff},
		{"flag off, raw, override ambito", false, raw, "ambito", NetnsOff},

		// Flag acceso, plugin non-raw: sempre proxy, l'override è ignorato.
		{"flag on, non-raw", true, nonRaw, "", NetnsProxy},
		{"flag on, non-raw, override ambito ignorato", true, nonRaw, "ambito", NetnsProxy},

		// Flag acceso, plugin raw: ambito di default, proxy se forzato.
		{"flag on, raw, auto", true, raw, "", NetnsAmbito},
		{"flag on, raw, override proxy", true, raw, "proxy", NetnsProxy},
		{"flag on, raw, override ambito", true, raw, "ambito", NetnsAmbito},
		{"flag on, raw, override maiuscolo/spazi", true, raw, "  PROXY ", NetnsProxy},
		{"flag on, raw, override ignoto", true, raw, "boh", NetnsAmbito},
	}
	for _, c := range casi {
		t.Run(c.nome, func(t *testing.T) {
			got := RisolviNetnsMode(c.globale, c.man, c.override)
			if got != c.voluto {
				t.Fatalf("RisolviNetnsMode(%v, raw=%v, %q) = %v, voluto %v",
					c.globale, c.man.RawNetwork, c.override, got, c.voluto)
			}
		})
	}
}

func TestNetnsModeString(t *testing.T) {
	casi := map[NetnsMode]string{
		NetnsOff:    "off",
		NetnsProxy:  "proxy",
		NetnsAmbito: "ambito",
	}
	for m, voluto := range casi {
		if got := m.String(); got != voluto {
			t.Errorf("NetnsMode(%d).String() = %q, voluto %q", m, got, voluto)
		}
	}
}

func TestNetnsGlobaleAttivo(t *testing.T) {
	// Default OFF: senza la variabile il flag è spento.
	t.Run("assente", func(t *testing.T) {
		t.Setenv(envNetns, "")
		if NetnsGlobaleAttivo() {
			t.Fatal("senza PLUGIN_NETNS il flag deve essere spento (default off)")
		}
	})
	accesi := []string{"1", "true", "on", "yes", "ON", " Yes ", "TRUE"}
	for _, v := range accesi {
		t.Run("acceso_"+v, func(t *testing.T) {
			t.Setenv(envNetns, v)
			if !NetnsGlobaleAttivo() {
				t.Fatalf("PLUGIN_NETNS=%q deve accendere il flag", v)
			}
		})
	}
	spenti := []string{"0", "false", "off", "no", "", "qualcosa", "2"}
	for _, v := range spenti {
		t.Run("spento_"+v, func(t *testing.T) {
			t.Setenv(envNetns, v)
			if NetnsGlobaleAttivo() {
				t.Fatalf("PLUGIN_NETNS=%q deve lasciare il flag spento", v)
			}
		})
	}
}

// TestDefaultLimitsNetnsOff verifica il vincolo fermo: a flag spento (e sempre
// in DefaultLimits) la modalità è NetnsOff, cioè il comportamento di oggi.
func TestDefaultLimitsNetnsOff(t *testing.T) {
	if DefaultLimits().NetnsMode != NetnsOff {
		t.Fatal("DefaultLimits non deve impostare un netns: la modalità la decide il chiamante")
	}
}
