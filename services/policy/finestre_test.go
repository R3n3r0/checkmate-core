package policy

import (
	"strings"
	"testing"

	// I test non dipendono dai fusi installati sulla macchina.
	_ "time/tzdata"
)

func TestParseFinestraBuone(t *testing.T) {
	casi := map[string]string{
		"lun-ven 08:00-19:00 Europe/Rome":   "lun-ven 08:00-19:00 Europe/Rome",
		"  Mon-Fri  08:00-19:00   UTC ":     "lun-ven 08:00-19:00 UTC",
		"sab,dom 00:00-24:00 Europe/Rome":   "sab,dom 00:00-24:00 Europe/Rome",
		"sat,SUN 00:00-24:00 Europe/Rome":   "sab,dom 00:00-24:00 Europe/Rome",
		"* 22:00-06:00 UTC":                 "* 22:00-06:00 UTC",
		"lun-dom 22:00-06:00 UTC":           "* 22:00-06:00 UTC",
		"ven-lun 22:00-06:00 Europe/Rome":   "lun,ven-dom 22:00-06:00 Europe/Rome",
		"LUN,mer 09:30-10:00 Asia/Tokyo":    "lun,mer 09:30-10:00 Asia/Tokyo",
		"mer,lun,mer 09:30-10:00 UTC":       "lun,mer 09:30-10:00 UTC",
		"lun-mer,ven 00:00-00:01 UTC":       "lun-mer,ven 00:00-00:01 UTC",
		"dom 23:59-00:00 America/New_York":  "dom 23:59-00:00 America/New_York",
		"gio 12:00-13:00 America/Sao_Paulo": "gio 12:00-13:00 America/Sao_Paulo",
	}
	for in, atteso := range casi {
		f, err := ParseFinestra(in)
		if err != nil {
			t.Fatalf("%q: %v", in, err)
		}
		if f.String() != atteso {
			t.Fatalf("%q: %q, atteso %q", in, f.String(), atteso)
		}
		// Il testo canonico si rilegge uguale.
		g, err := ParseFinestra(f.String())
		if err != nil || g.String() != atteso {
			t.Fatalf("%q riletto: %q, %v", atteso, g.String(), err)
		}
	}
}

func TestParseFinestraCattive(t *testing.T) {
	casi := map[string]string{
		"":                                                 "attesa",
		"lun 08:00-19:00":                                  "attesa",
		"lun 08:00 19:00 UTC":                              "attesa",
		"lun 08:00-19:00 UTC extra":                        "attesa",
		"lun 8:00-19:00 UTC":                               "ora",
		"lun 08:0-19:00 UTC":                               "ora",
		"lun 08-19 UTC":                                    "ora",
		"lun 08:00-25:00 UTC":                              "ora",
		"lun 08:60-09:00 UTC":                              "ora",
		"lun 24:00-02:00 UTC":                              "ora",
		"lun 24:01-02:00 UTC":                              "ora",
		"lun 0８:00-19:00 UTC":                              "ora",
		"lun 08:00-08:00 UTC":                              "coincidono",
		"lun 08:00 UTC":                                    "orario",
		"lun 0800-1900 UTC":                                "ora",
		"xyz 08:00-09:00 UTC":                              "giorno",
		"lun, 08:00-09:00 UTC":                             "giorno",
		"lun- 08:00-09:00 UTC":                             "giorno",
		"lunedì 08:00-09:00 UTC":                           "giorno",
		"** 08:00-09:00 UTC":                               "giorno",
		"lun 08:00-19:00 Local":                            "fuso",
		"lun 08:00-19:00 Mars/Olympus":                     "fuso",
		"lun 08:00-19:00 ../../etc/passwd":                 "fuso",
		"lun 08:00-19:00 /etc/localtime":                   "fuso",
		"lun 08:00-19:00 " + strings.Repeat("A", 70):       "fuso",
		strings.Repeat("lun,", 30) + "lun 08:00-09:00 UTC": "caratteri",
	}
	for in, parola := range casi {
		_, err := ParseFinestra(in)
		if err == nil {
			t.Fatalf("%q accettata", in)
		}
		if !strings.Contains(err.Error(), parola) {
			t.Fatalf("%q: %v, atteso che dica %q", in, err, parola)
		}
	}
}
