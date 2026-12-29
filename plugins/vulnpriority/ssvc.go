package main

import (
	"fmt"
	"strings"

	"go-va-continous-scanner/plugincontract"
)

// Decisioni SSVC dell'albero della CISA, dalla meno alla piu' urgente.
// "none" non e' una decisione dell'albero: vuol dire che i punti di
// decisione non sono noti (manca l'ADP della CISA per la CVE).
const (
	decNessuna    = "none"
	decTrack      = "track"
	decTrackStar  = "track*"
	decAttend     = "attend"
	decAct        = "act"
	esNessuno     = "none"
	esPoC         = "poc"
	esAttivo      = "active"
	impParziale   = "partial"
	impTotale     = "total"
	missioneBassa = "low"
	missioneMedia = "medium"
	missioneAlta  = "high"
)

// rangoDecisione ordina le decisioni: serve a min_decision e all'ordinamento.
var rangoDecisione = map[string]int{decNessuna: 0, decTrack: 1, decTrackStar: 2, decAttend: 3, decAct: 4}

// etichettaDecisione e' la forma con cui la CISA scrive le decisioni, usata
// nei titoli.
var etichettaDecisione = map[string]string{
	decNessuna: "None", decTrack: "Track", decTrackStar: "Track*", decAttend: "Attend", decAct: "Act",
}

// gravitaDecisione traduce la decisione nella gravita' del finding ssvc: Act
// e' critical, Attend high (la scheda della roadmap), Track* medium, Track
// low. La gravita' finale non scende mai sotto quella dei membri.
var gravitaDecisione = map[string]plugincontract.Severity{
	decNessuna:   plugincontract.SeverityInfo,
	decTrack:     plugincontract.SeverityLow,
	decTrackStar: plugincontract.SeverityMedium,
	decAttend:    plugincontract.SeverityHigh,
	decAct:       plugincontract.SeverityCritical,
}

// alberoCISA e' la tabella delle decisioni del CISA SSVC Guide (novembre
// 2022), la stessa dell'albero "CISA Coordinator" di certcc/SSVC: chiave
// "<exploitation>/<automatable>/<technical impact>/<mission & well-being>".
// Le 36 combinazioni ci sono tutte: un valore mancante sarebbe un errore di
// questa tabella, e il test lo verifica.
var alberoCISA = map[string]string{
	"none/no/partial/low": decTrack, "none/no/partial/medium": decTrack, "none/no/partial/high": decTrack,
	"none/no/total/low": decTrack, "none/no/total/medium": decTrack, "none/no/total/high": decTrackStar,
	"none/yes/partial/low": decTrack, "none/yes/partial/medium": decTrack, "none/yes/partial/high": decAttend,
	"none/yes/total/low": decTrack, "none/yes/total/medium": decTrack, "none/yes/total/high": decAttend,

	"poc/no/partial/low": decTrack, "poc/no/partial/medium": decTrack, "poc/no/partial/high": decTrackStar,
	"poc/no/total/low": decTrack, "poc/no/total/medium": decTrackStar, "poc/no/total/high": decAttend,
	"poc/yes/partial/low": decTrack, "poc/yes/partial/medium": decTrack, "poc/yes/partial/high": decAttend,
	"poc/yes/total/low": decTrack, "poc/yes/total/medium": decTrackStar, "poc/yes/total/high": decAttend,

	"active/no/partial/low": decTrack, "active/no/partial/medium": decTrack, "active/no/partial/high": decAttend,
	"active/no/total/low": decTrack, "active/no/total/medium": decAttend, "active/no/total/high": decAct,
	"active/yes/partial/low": decAttend, "active/yes/partial/medium": decAttend, "active/yes/partial/high": decAct,
	"active/yes/total/low": decAttend, "active/yes/total/medium": decAct, "active/yes/total/high": decAct,
}

// PuntiSSVC sono i punti di decisione che la CISA pubblica per una CVE
// nell'ADP di Vulnrichment (containers.adp, providerMetadata CISA-ADP,
// metrics[].other con type "ssvc").
type PuntiSSVC struct {
	Exploitation    string `json:"exploitation"`
	Automatable     string `json:"automatable"`
	TechnicalImpact string `json:"technical_impact"`
	Versione        string `json:"version,omitempty"`
	Data            string `json:"timestamp,omitempty"`
}

// normalizzaPunto riporta un valore dell'ADP alla forma della tabella:
// minuscolo, "public poc" diventa "poc". Un valore fuori dall'albero e'
// un errore della fonte, e la CVE resta senza decisione.
func normalizzaPunto(campo, v string) (string, bool) {
	v = strings.ToLower(strings.TrimSpace(v))
	switch campo {
	case "exploitation":
		switch v {
		case "none", "poc", "active":
			return v, true
		case "public poc", "public_poc", "proof-of-concept":
			return esPoC, true
		}
	case "automatable":
		if v == "yes" || v == "no" {
			return v, true
		}
	case "technical impact":
		if v == impParziale || v == impTotale {
			return v, true
		}
	}
	return "", false
}

// Valutazione e' la decisione SSVC di una CVE su un asset.
type Valutazione struct {
	Decisione string
	// Sfruttamento e' il valore usato per la decisione: quello dell'ADP,
	// portato ad "active" se la CVE e' in un catalogo KEV.
	Sfruttamento string
	// FonteSfruttamento dice da dove viene: adp, cisa-kev, vulncheck-kev.
	FonteSfruttamento string
	Automatizzabile   string
	Impatto           string
	Missione          string
	FonteMissione     string
}

// Decidi applica l'albero della CISA. adp nil = punti non noti: decisione
// "none", anche se la CVE e' in un KEV (lo sfruttamento da solo non basta
// all'albero, e inventare gli altri punti sarebbe peggio).
func Decidi(adp *PuntiSSVC, inKEV string, missione, fonteMissione string) (Valutazione, error) {
	v := Valutazione{Decisione: decNessuna, Missione: missione, FonteMissione: fonteMissione}
	if adp == nil {
		if inKEV != "" {
			v.Sfruttamento, v.FonteSfruttamento = esAttivo, inKEV
		}
		return v, nil
	}
	v.Sfruttamento, v.FonteSfruttamento = adp.Exploitation, "adp"
	if inKEV != "" && v.Sfruttamento != esAttivo {
		v.Sfruttamento, v.FonteSfruttamento = esAttivo, inKEV
	}
	v.Automatizzabile, v.Impatto = adp.Automatable, adp.TechnicalImpact
	d, ok := alberoCISA[v.Sfruttamento+"/"+v.Automatizzabile+"/"+v.Impatto+"/"+missione]
	if !ok {
		return v, fmt.Errorf("combinazione SSVC %s/%s/%s/%s fuori dall'albero", v.Sfruttamento, v.Automatizzabile, v.Impatto, missione)
	}
	v.Decisione = d
	return v, nil
}

// LeggiDecisione valida min_decision.
func LeggiDecisione(campo, s, def string) (string, error) {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" {
		return def, nil
	}
	if _, ok := rangoDecisione[s]; !ok || s == decNessuna {
		return "", fmt.Errorf("%s %q non valida (track, track*, attend, act)", campo, s)
	}
	return s, nil
}

// LeggiMissione valida un livello di Mission & Well-being.
func LeggiMissione(campo, s, def string) (string, error) {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" {
		return def, nil
	}
	switch s {
	case missioneBassa, missioneMedia, missioneAlta:
		return s, nil
	}
	return "", fmt.Errorf("%s %q non valido (low, medium, high)", campo, s)
}

// missioneDaCriticita traduce la criticita' della pagina Asset nel livello
// di Mission & Well-being: critical e high sono high.
func missioneDaCriticita(c string) string {
	switch strings.ToLower(strings.TrimSpace(c)) {
	case "critical", "high":
		return missioneAlta
	case "medium":
		return missioneMedia
	case "low":
		return missioneBassa
	}
	return ""
}
