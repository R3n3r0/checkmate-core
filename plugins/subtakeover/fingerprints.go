package main

import (
	_ "embed"
	"fmt"
	"regexp"
	"strings"

	"go-va-continous-scanner/plugins/findingkit"
)

// fingerprintsJSON e' il catalogo curato dei servizi con takeover
// documentato. Si aggiorna con una nuova versione del plugin, non dalla config.
//
//go:embed fingerprints.json
var fingerprintsJSON []byte

// Servizio e' una voce del catalogo.
type Servizio struct {
	// ID e' la Key del finding: kebab-case e stabile.
	ID   string `json:"service"`
	Nome string `json:"name"`
	// CNAME sono i suffissi del target, con "*" come jolly dentro il
	// suffisso ("s3-website*.amazonaws.com").
	CNAME []string `json:"cname"`
	// Firme sono i testi della pagina che il servizio mostra per un nome non
	// assegnato a nessun cliente. Vuoto = solo rilevamento via NXDOMAIN.
	Firme []string `json:"fingerprint"`
	// Status, se diverso da 0, e' lo status atteso insieme alla firma.
	Status int `json:"status"`
	// NXDomain: un target che non esiste basta a confermare, perche' il nome
	// si registra presso il servizio (Azure, Elastic Beanstalk).
	NXDomain    bool     `json:"nxdomain"`
	Riferimenti []string `json:"references"`
}

type catalogo struct {
	Commento string     `json:"comment"`
	Servizi  []Servizio `json:"services"`
}

var (
	idServizio   = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)
	suffissoCNAM = regexp.MustCompile(`^[a-z0-9*]([a-z0-9*-]*[a-z0-9*])?(\.[a-z0-9*]([a-z0-9*-]*[a-z0-9*])?)+$`)
)

// Catalogo e' il catalogo letto all'avvio. Un catalogo non valido e' un errore
// di build: il test lo verifica, e init si ferma.
var Catalogo = func() []Servizio {
	s, err := leggiCatalogo(fingerprintsJSON)
	if err != nil {
		panic("fingerprints.json: " + err.Error())
	}
	return s
}()

func leggiCatalogo(b []byte) ([]Servizio, error) {
	var c catalogo
	if err := findingkit.LeggiConfig(b, &c); err != nil {
		return nil, err
	}
	if len(c.Servizi) == 0 {
		return nil, fmt.Errorf("nessun servizio")
	}
	visti := map[string]bool{}
	for _, s := range c.Servizi {
		if !idServizio.MatchString(s.ID) || s.ID == keyOrfano {
			return nil, fmt.Errorf("id %q non valido", s.ID)
		}
		if visti[s.ID] {
			return nil, fmt.Errorf("id %q ripetuto", s.ID)
		}
		visti[s.ID] = true
		if s.Nome == "" || len(s.CNAME) == 0 {
			return nil, fmt.Errorf("%s: name e cname obbligatori", s.ID)
		}
		if len(s.Firme) == 0 && !s.NXDomain {
			return nil, fmt.Errorf("%s: serve una fingerprint o nxdomain", s.ID)
		}
		for _, c := range s.CNAME {
			if !suffissoCNAM.MatchString(c) || !strings.Contains(strings.Trim(c, "*."), ".") {
				return nil, fmt.Errorf("%s: suffisso %q non valido", s.ID, c)
			}
		}
		for _, f := range s.Firme {
			if len(strings.TrimSpace(f)) < 8 {
				return nil, fmt.Errorf("%s: fingerprint %q troppo corta", s.ID, f)
			}
		}
	}
	return c.Servizi, nil
}

// Corrisponde dice se il target CNAME appartiene al servizio: e' uguale a un
// suffisso o finisce con "."+suffisso.
func (s Servizio) Corrisponde(target string) bool {
	for _, p := range s.CNAME {
		if findingkit.Glob(p, target) || findingkit.Glob("*."+p, target) {
			return true
		}
	}
	return false
}

// TrovaServizio cerca il servizio di una catena CNAME, dal primo target
// all'ultimo: il primo riconosciuto e' quello a cui il nome e' stato
// assegnato (gli hop successivi sono spesso l'infrastruttura del provider).
func TrovaServizio(catena []string) (*Servizio, string) {
	for _, t := range catena {
		for i := range Catalogo {
			if Catalogo[i].Corrisponde(t) {
				return &Catalogo[i], t
			}
		}
	}
	return nil, ""
}

// CercaFirma ritorna la firma del servizio trovata nel corpo, "" se nessuna.
func (s Servizio) CercaFirma(status int, corpo string) string {
	if s.Status != 0 && status != s.Status {
		return ""
	}
	for _, f := range s.Firme {
		if strings.Contains(corpo, f) {
			return f
		}
	}
	return ""
}
