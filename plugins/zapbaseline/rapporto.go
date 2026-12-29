package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"go-va-continous-scanner/plugincontract"
	"io"
	"os"
	"path/filepath"
)

// esitoAvvisi e' la traduzione del rapporto in righe e finding.
type esitoAvvisi struct {
	Righe      []map[string]any
	Finding    []plugincontract.Finding
	PerRischio map[string]int
	// Scartati sono gli avvisi sotto min_risk o min_confidence, o falsi
	// positivi.
	Scartati int
	// AltriSiti sono i siti del rapporto fuori dall'origine: con lo scope
	// del contesto non dovrebbero esserci.
	AltriSiti []string
	Troncato  bool
}

// rapportoZAP e' il modello "traditional-json" dell'add-on reports.
type rapportoZAP struct {
	Versione string `json:"@version"`
	Siti     []struct {
		Nome   string       `json:"@name"`
		Host   string       `json:"@host"`
		Porta  string       `json:"@port"`
		SSL    string       `json:"@ssl"`
		Avvisi []avvisoGrez `json:"alerts"`
	} `json:"site"`
}

type avvisoGrez struct {
	PluginID    string        `json:"pluginid"`
	AlertRef    string        `json:"alertRef"`
	Alert       string        `json:"alert"`
	Nome        string        `json:"name"`
	Rischio     string        `json:"riskcode"`
	Confidenza  string        `json:"confidence"`
	Descrizione string        `json:"desc"`
	Soluzione   string        `json:"solution"`
	Riferimenti string        `json:"reference"`
	CWE         string        `json:"cweid"`
	WASC        string        `json:"wascid"`
	Istanze     []istanzaGrez `json:"instances"`
	// Sistemico: ZAP considera la regola un problema dell'intero sito (un
	// header che manca su ogni pagina), e ne conserva al massimo
	// alert.systemicLimit istanze.
	Sistemico bool `json:"systemic"`
}

type istanzaGrez struct {
	URI       string `json:"uri"`
	Metodo    string `json:"method"`
	Parametro string `json:"param"`
	Evidenza  string `json:"evidence"`
}

// leggiRapporto legge il rapporto JSON scritto da ZAP nella directory. Il
// nome del file lo sceglie l'add-on reports (estensione aggiunta), quindi si
// prende l'unico .json presente.
func leggiRapporto(dir string) (*rapportoZAP, error) {
	file, err := filepath.Glob(filepath.Join(dir, "*.json"))
	if err != nil || len(file) == 0 {
		return nil, errors.New("nessun rapporto JSON")
	}
	if len(file) > 1 {
		return nil, fmt.Errorf("%d rapporti JSON, atteso uno", len(file))
	}
	f, err := os.Open(file[0])
	if err != nil {
		return nil, err
	}
	defer f.Close()
	lr := &io.LimitedReader{R: f, N: maxRapporto + 1}
	var r rapportoZAP
	if err := json.NewDecoder(lr).Decode(&r); err != nil {
		if lr.N <= 0 {
			return nil, fmt.Errorf("rapporto oltre %d MiB", maxRapporto>>20)
		}
		return nil, fmt.Errorf("rapporto non valido: %v", err)
	}
	return &r, nil
}
