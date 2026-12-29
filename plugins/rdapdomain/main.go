// rdap-domain legge la registrazione di un dominio via RDAP (RFC 9082/9083):
// registrar, date di creazione e scadenza, stati EPP, nameserver e DNSSEC.
//
// Il server RDAP del registro si trova con il bootstrap di IANA (dns.json,
// RFC 9224), tenuto in memoria per 24 ore. Le richieste passano da netguard.
//
// I finding servono a non farsi scadere un dominio: la scadenza e' sempre
// emessa (info, medium a ridosso, high se scaduto), cosi' un rinnovo risulta
// come "cambiato"; poi DNSSEC non attivo e il blocco dei trasferimenti
// assente.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugincontract/serve"
	"go-va-continous-scanner/plugins/netguard"
	"go-va-continous-scanner/plugins/xform"
)

// URL del bootstrap di IANA. EnvURLBootstrap la sostituisce ed esiste per i
// test: non e' nella config del nodo, dove permetterebbe di indicare un
// server RDAP qualunque.
const (
	urlBootstrap    = "https://data.iana.org/rdap/dns.json"
	EnvURLBootstrap = "RDAP_DOMAIN_BOOTSTRAP_URL"
)

type config struct {
	// Domain da verificare. Vuoto = dal dato in ingresso.
	Domain     string `json:"domain"`
	DomainPath string `json:"domain_path"`
	// WarnDays: giorni prima della scadenza da cui la gravita' sale a
	// medium. Default 30, 1-365.
	WarnDays int `json:"warn_days"`
	// TimeoutMs limita l'intera esecuzione. Default 30000, massimo 120000.
	TimeoutMs int `json:"timeout_ms"`
}

const (
	kindDominio = "domain"

	avvisoDefault  = 30
	avvisoMassimo  = 365
	timeoutDefault = 30 * time.Second
	timeoutMassimo = 2 * time.Minute
	durataCache    = 24 * time.Hour

	maxBootstrap = 4 << 20
	maxRisposta  = 1 << 20
	maxStati     = 30
	maxNS        = 20
	maxEntita    = 3 // profondita' delle entita' annidate
	maxValore    = 200
)

type rdapdomain struct{}

func (rdapdomain) Execute(ctx context.Context, in plugincontract.Input) (plugincontract.Output, error) {
	cfg, err := leggiConfig(in.Config)
	if err != nil {
		return plugincontract.Output{}, err
	}
	grezzo, err := risolviDominio(cfg, in.Data)
	if err != nil {
		return plugincontract.Output{}, err
	}
	nome, err := NormalizzaDominio(grezzo)
	if err != nil {
		return plugincontract.Output{}, err
	}
	registrato := Registrabile(nome)
	timeout := timeoutDefault
	if cfg.TimeoutMs > 0 {
		timeout = time.Duration(cfg.TimeoutMs) * time.Millisecond
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	res := map[string]any{"domain": registrato}
	if registrato != nome {
		res["queried"] = nome
	}
	client := netguard.Client(timeout)
	dom, server, err := Interroga(ctx, client, registrato)
	if server != "" {
		res["rdap_server"] = server
	}
	if err != nil && !errors.Is(err, errNonTrovato) {
		res["error"] = err.Error()
		righe := []map[string]any{{"check": "rdap", "value": "", "severity": "", "detail": res["error"]}}
		render, _ := json.Marshal(map[string]any{"rows": righe})
		// Il controllo non e' stato fatto: niente uscita findings.
		return plugincontract.Output{Data: map[string]any{"result": res}, Render: render}, nil
	}
	righe, findings := Valuta(registrato, dom, cfg.WarnDays, adesso(), res)
	render, _ := json.Marshal(map[string]any{"rows": righe})
	return plugincontract.Output{
		Data:   map[string]any{"result": res, plugincontract.FindingsPort: plugincontract.FindingsData(findings)},
		Render: render,
	}, nil
}

// adesso e' sostituibile nei test.
var adesso = time.Now

func leggiConfig(raw json.RawMessage) (config, error) {
	var cfg config
	if len(raw) > 0 {
		dec := json.NewDecoder(strings.NewReader(string(raw)))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&cfg); err != nil {
			return cfg, fmt.Errorf("config non valida: %w", err)
		}
	}
	if cfg.WarnDays == 0 {
		cfg.WarnDays = avvisoDefault
	}
	if cfg.WarnDays < 1 || cfg.WarnDays > avvisoMassimo {
		return cfg, fmt.Errorf("warn_days %d fuori scala (1-%d)", cfg.WarnDays, avvisoMassimo)
	}
	if cfg.TimeoutMs < 0 || time.Duration(cfg.TimeoutMs)*time.Millisecond > timeoutMassimo {
		return cfg, fmt.Errorf("timeout_ms %d fuori scala (1-%d)", cfg.TimeoutMs, timeoutMassimo.Milliseconds())
	}
	return cfg, nil
}

func risolviDominio(cfg config, dati map[string]any) (string, error) {
	if d := strings.TrimSpace(cfg.Domain); d != "" {
		return d, nil
	}
	v, ok := xform.SoloValore(dati, "domain")
	if !ok {
		return "", fmt.Errorf("dominio mancante: indicalo in configurazione o collega un nodo a monte")
	}
	if p := strings.TrimSpace(cfg.DomainPath); p != "" {
		got, trovato := xform.Lookup(v, p)
		if !trovato {
			return "", fmt.Errorf("il campo %q non esiste nel dato in ingresso", p)
		}
		v = got
	}
	if _, ok := v.(string); !ok {
		return "", fmt.Errorf("il dominio in ingresso non e' una stringa: indica domain_path")
	}
	return strings.TrimSpace(xform.ToString(v)), nil
}

var Plugin plugincontract.Plugin = rdapdomain{}

func main() { serve.Serve(Plugin) }
