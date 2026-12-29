package main

import (
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"go-va-continous-scanner/plugins/xform"
)

// bersaglio ricava host e porte da configurazione e dato in ingresso.
func bersaglio(cfg config, dati map[string]any) (opzioni, error) {
	o := opzioni{
		Timeout:      time.Duration(cfg.TimeoutMs) * time.Millisecond,
		Attesa:       time.Duration(cfg.AttesaMs) * time.Millisecond,
		Parallelismo: cfg.Parallelismo,
		HTTP:         map[int]bool{},
	}
	ph := cfg.PorteHTTP
	if len(ph) == 0 {
		ph = porteHTTP
	}
	for _, p := range ph {
		o.HTTP[p] = true
	}

	host := strings.TrimSpace(cfg.Host)
	var porte []int
	if v, ok := xform.SoloValore(dati, "target"); ok && v != nil {
		h, p, http, err := daIngresso(v, cfg.HostPath)
		if err != nil {
			return o, err
		}
		if host == "" {
			host = h
		}
		porte = p
		for _, x := range http {
			o.HTTP[x] = true
		}
	}
	if len(cfg.Porte) > 0 {
		porte = cfg.Porte
	}

	host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	if host == "" {
		return o, fmt.Errorf("host mancante: indicalo in configurazione o collega port-scan o nmap-scan")
	}
	if len(host) > maxNome || !hostValido.MatchString(host) {
		return o, fmt.Errorf("host non valido: %q — ammessi hostname e IP", tronca(host, 80))
	}
	o.Host = host

	visti := map[int]bool{}
	for _, p := range porte {
		if p < 1 || p > 65535 {
			return o, fmt.Errorf("porta %d fuori scala (1-65535)", p)
		}
		if !visti[p] {
			visti[p] = true
			o.Porte = append(o.Porte, p)
		}
	}
	if len(o.Porte) > maxPorte {
		return o, fmt.Errorf("troppe porte (%d, massimo %d): restringi la scansione a monte o indica ports", len(o.Porte), maxPorte)
	}
	sort.Ints(o.Porte)
	// Il caso peggiore deve stare nel tempo massimo.
	giri := (len(o.Porte) + o.Parallelismo - 1) / o.Parallelismo
	peggiore := time.Duration(giri) * (o.Timeout + 2*o.Attesa)
	if peggiore > durataMassima-5*time.Second {
		return o, fmt.Errorf("%d porte con concurrency %d, timeout_ms e wait_ms indicati richiedono fino a %s, oltre %s: aumenta concurrency o riduci i tempi", len(o.Porte), o.Parallelismo, peggiore, durataMassima-5*time.Second)
	}
	return o, nil
}

// daIngresso legge host, porte e porte HTTP dal nodo a monte. Si passa da JSON
// cosi' che i dati abbiano la stessa forma nei due runtime.
func daIngresso(v any, hostPath string) (string, []int, []int, error) {
	var g any
	b, err := json.Marshal(v)
	if err != nil {
		return "", nil, nil, fmt.Errorf("dato in ingresso non serializzabile")
	}
	json.Unmarshal(b, &g)
	if p := strings.TrimSpace(hostPath); p != "" {
		h, ok := xform.Lookup(g, p)
		if !ok {
			return "", nil, nil, fmt.Errorf("il campo %q non esiste nel dato in ingresso", p)
		}
		s, ok := h.(string)
		if !ok {
			return "", nil, nil, fmt.Errorf("il campo %q non e' una stringa", p)
		}
		_, porte, http, err := daIngresso(g, "")
		return s, porte, http, err
	}

	switch t := g.(type) {
	case string:
		return strings.TrimSpace(t), nil, nil, nil
	case []any:
		porte, http, err := daRighe(t)
		return "", porte, http, err
	case map[string]any:
		host, _ := t["host"].(string)
		var porte, http []int
		// nmap-scan: services con porta, protocollo e nome del servizio.
		if s, ok := t["services"].([]any); ok {
			p, h, err := daRighe(s)
			if err != nil {
				return "", nil, nil, err
			}
			porte, http = p, h
		}
		// port-scan (e nmap-scan): open, lista di porte aperte.
		if len(porte) == 0 {
			if l, ok := t["open"].([]any); ok {
				p, _, err := daRighe(l)
				if err != nil {
					return "", nil, nil, err
				}
				porte = p
			}
		}
		if len(porte) == 0 {
			if n, ok := t["port"].(float64); ok {
				porte = []int{int(n)}
			}
		}
		return strings.TrimSpace(host), porte, http, nil
	case nil:
		return "", nil, nil, nil
	}
	return "", nil, nil, fmt.Errorf("dato in ingresso non riconosciuto: attesi il result di port-scan o nmap-scan, una lista di porte o un host")
}

func daRighe(righe []any) ([]int, []int, error) {
	if len(righe) > maxRigheIngr {
		return nil, nil, fmt.Errorf("troppe righe in ingresso (%d, massimo %d)", len(righe), maxRigheIngr)
	}
	var porte, http []int
	for i, r := range righe {
		switch x := r.(type) {
		case float64:
			if x != float64(int(x)) {
				return nil, nil, fmt.Errorf("porta non intera alla riga %d", i+1)
			}
			porte = append(porte, int(x))
		case string:
			n, err := strconv.Atoi(strings.TrimSpace(x))
			if err != nil {
				return nil, nil, fmt.Errorf("porta non valida alla riga %d", i+1)
			}
			porte = append(porte, n)
		case map[string]any:
			if p, _ := x["protocol"].(string); p != "" && !strings.EqualFold(p, "tcp") {
				continue // banner-grab parla solo TCP
			}
			if s, _ := x["state"].(string); s != "" && s != "open" {
				continue
			}
			n, ok := x["port"].(float64)
			if !ok || n != float64(int(n)) {
				return nil, nil, fmt.Errorf("porta mancante o non intera alla riga %d", i+1)
			}
			porte = append(porte, int(n))
			nome, _ := x["service"].(string)
			tunnel, _ := x["tunnel"].(string)
			if strings.HasPrefix(strings.ToLower(nome), "http") && !strings.Contains(strings.ToLower(nome), "https") && tunnel == "" {
				http = append(http, int(n))
			}
		default:
			return nil, nil, fmt.Errorf("riga %d non riconosciuta: attesa una porta", i+1)
		}
	}
	return porte, http, nil
}
