package main

// Configurazione del plugin, parametri derivati e filtri sui finding in
// ingresso (lettura e validazione della config, scelta dei soli finding con
// CVE).

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/findingkit"
)

const (
	// KindVerificato è il kind dei finding emessi da poc-verify.
	KindVerificato = "poc-verified"

	timeoutDefault    = 30 * time.Second
	maxTimeout        = 120
	verificheDefault  = 25
	verificheMassime  = 200
	pausaControlli    = 150 * time.Millisecond // rate limit basso fra un controllo e l'altro
	maxImpatto        = 1200
	maxPassi          = 1200
	maxProvaTesto     = 400
	maxCorpoHTTP      = 256 << 10 // corpo letto al massimo per i controlli HTTP
	maxRispostaLLM    = 1 << 20
	tokenRisposta     = 2000
	x11DisplayMassimo = 255
)

var nomeVariabile = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)

// regexCVE è la forma canonica di un identificativo CVE (come enrich.RegexCVE,
// ricopiata per tenere il pacchetto autonomo).
var regexCVE = regexp.MustCompile(`CVE-[0-9]{4}-[0-9]{4,7}`)

type config struct {
	// Provider del modello: anthropic, openai, offline; vuoto = automatico.
	Provider string `json:"provider"`
	// Model è il nome del modello (facoltativo).
	Model string `json:"model"`
	// BaseURL è l'endpoint OpenAI-compatibile (solo provider openai).
	BaseURL string `json:"base_url"`
	// APIKeyEnv è il nome della variabile con la chiave API.
	APIKeyEnv string `json:"api_key_env"`
	// TimeoutS è il timeout di ogni chiamata/connessione.
	TimeoutS int `json:"timeout_s"`
	// SoloCVE lavora solo sui finding con una CVE (key o evidence.cves, anche
	// l'evidenza di exploit-intel se presente).
	SoloCVE bool `json:"solo_cve"`
	// MaxVerifiche è il tetto ai finding verificati per esecuzione.
	MaxVerifiche int `json:"max_verifiche"`
	// AlzaGravita alza di un grado la gravità del finding emesso, ma solo se la
	// verifica ha confermato il problema.
	AlzaGravita bool `json:"alza_gravita"`
	// PerX11 sono i display X11 ammessi per il controllo x11 (porta 6000+N).
	PerX11 []int `json:"per_x11"`
	// FailOnError fa fallire il nodo se il provider non risponde.
	FailOnError bool `json:"fail_on_error"`
}

type parametri struct {
	config
	timeout time.Duration
	x11     map[int]bool
}

func leggiConfig(raw json.RawMessage) (parametri, error) {
	var p parametri
	if err := findingkit.LeggiConfig(raw, &p.config); err != nil {
		return p, err
	}
	switch p.Provider {
	case "", providerAnthropic, providerOpenAI, providerOffline:
	default:
		return p, fmt.Errorf("provider %q non valido (anthropic, openai, offline; vuoto = automatico)", p.Provider)
	}
	if p.BaseURL != "" {
		if p.Provider == providerAnthropic {
			return p, fmt.Errorf("base_url vale solo per il provider openai: per Anthropic l'endpoint si sceglie con ANTHROPIC_BASE_URL")
		}
		if !strings.HasPrefix(p.BaseURL, "https://") && !strings.HasPrefix(p.BaseURL, "http://") {
			return p, fmt.Errorf("base_url deve essere una URL http(s)")
		}
	}
	if p.APIKeyEnv != "" && !nomeVariabile.MatchString(p.APIKeyEnv) {
		return p, fmt.Errorf("api_key_env deve essere il nome di una variabile d'ambiente, non il suo valore")
	}
	if len(p.Model) > 200 {
		return p, fmt.Errorf("model troppo lungo")
	}
	p.timeout = timeoutDefault
	if p.TimeoutS != 0 {
		if p.TimeoutS < 1 || p.TimeoutS > maxTimeout {
			return p, fmt.Errorf("timeout_s fra 1 e %d", maxTimeout)
		}
		p.timeout = time.Duration(p.TimeoutS) * time.Second
	}
	if p.MaxVerifiche == 0 {
		p.MaxVerifiche = verificheDefault
	} else if p.MaxVerifiche < 1 || p.MaxVerifiche > verificheMassime {
		return p, fmt.Errorf("max_verifiche fra 1 e %d", verificheMassime)
	}
	// I display X11 ammessi: se non ne arriva nessuno, il display 0 (porta 6000).
	p.x11 = map[int]bool{}
	if len(p.PerX11) == 0 {
		p.x11[0] = true
	}
	for _, n := range p.PerX11 {
		if n < 0 || n > x11DisplayMassimo {
			return p, fmt.Errorf("per_x11 contiene un display %d fuori da 0..%d", n, x11DisplayMassimo)
		}
		p.x11[n] = true
	}
	return p, nil
}

// conCVE dice se il finding porta almeno una CVE: la key, oppure l'evidenza
// cves (osv-lookup, scanner-import) o exploit_refs/cves di exploit-intel.
func conCVE(f plugincontract.Finding) bool {
	if regexCVE.MatchString(f.Key) {
		return true
	}
	for _, k := range []string{"cves", "cve", "exploit_refs"} {
		if v, ok := f.Evidence[k]; ok && regexCVE.MatchString(findingkit.Testo(v)) {
			return true
		}
	}
	return false
}
