package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"go-va-continous-scanner/plugincontract"
	"go-va-continous-scanner/plugins/manifestcheck"
)

func TestExecuteConNmapFinto(t *testing.T) {
	var visti []string
	originale := eseguiNmap
	eseguiNmap = func(_ context.Context, args []string) ([]byte, []byte, error) {
		visti = args
		return []byte(xmlConVersioni), nil, nil
	}
	defer func() { eseguiNmap = originale }()

	out, err := nmapscan{}.Execute(context.Background(), plugincontract.Input{
		Config: json.RawMessage(`{"host":"10.0.0.1","detect_versions":true,"ports":"22,443,3306"}`),
	})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if !contiene(visti, "-sV") {
		t.Errorf("argomenti = %v", visti)
	}
	res := out.Data["result"].(map[string]any)
	if res["open_csv"] != "22,443" {
		t.Errorf("open_csv = %v", res["open_csv"])
	}
	if len(out.Data["services"].([]map[string]any)) != 2 {
		t.Errorf("services = %v", out.Data["services"])
	}
	if fmt.Sprint(out.Data["open_ports"]) != "[22 443]" {
		t.Errorf("open_ports = %v", out.Data["open_ports"])
	}

	// Il render alimenta la tabella dichiarata nel manifest.
	var r struct {
		Rows []map[string]any `json:"rows"`
	}
	if err := json.Unmarshal(out.Render, &r); err != nil {
		t.Fatalf("render non JSON: %v", err)
	}
	if len(r.Rows) != 2 {
		t.Fatalf("righe = %d", len(r.Rows))
	}
	for _, col := range []string{"port", "state", "service", "product", "version"} {
		if _, c := r.Rows[0][col]; !c {
			t.Errorf("manca la colonna %q dichiarata nel manifest", col)
		}
	}
}

// nmap puo' uscire con codice != 0 e produrre comunque un XML valido: l'esito
// va riportato nel risultato, non fatto esplodere.
func TestExecuteNmapConWarning(t *testing.T) {
	originale := eseguiNmap
	eseguiNmap = func(_ context.Context, args []string) ([]byte, []byte, error) {
		return []byte(xmlHostGiu), []byte("Note: Host seems down.\naltro"), errors.New("exit status 1")
	}
	defer func() { eseguiNmap = originale }()

	out, err := nmapscan{}.Execute(context.Background(), plugincontract.Input{
		Config: json.RawMessage(`{"host":"10.0.0.9"}`),
	})
	if err != nil {
		t.Fatalf("un host giu' non e' un guasto del nodo: %v", err)
	}
	res := out.Data["result"].(map[string]any)
	if res["state"] != "down" {
		t.Errorf("state = %v", res["state"])
	}
	if !strings.Contains(fmt.Sprint(res["warning"]), "Host seems down") {
		t.Errorf("warning = %v", res["warning"])
	}
	// L'host va comunque riportato, anche se nmap non lo ha raggiunto.
	if res["host"] != "10.0.0.9" {
		t.Errorf("host = %v", res["host"])
	}
}

// Se nmap manca del tutto, l'errore deve essere chiaro: e' il caso di un rootfs
// preparato male.
func TestExecuteNmapAssente(t *testing.T) {
	originale := eseguiNmap
	eseguiNmap = func(_ context.Context, args []string) ([]byte, []byte, error) {
		return nil, nil, errors.New(`exec: "nmap": executable file not found in $PATH`)
	}
	defer func() { eseguiNmap = originale }()

	_, err := nmapscan{}.Execute(context.Background(), plugincontract.Input{
		Config: json.RawMessage(`{"host":"10.0.0.1"}`),
	})
	if err == nil || !strings.Contains(err.Error(), "nmap") {
		t.Fatalf("atteso un errore che nomini nmap, ho %v", err)
	}
}

func TestExecuteHostDalDato(t *testing.T) {
	var visti []string
	originale := eseguiNmap
	eseguiNmap = func(_ context.Context, args []string) ([]byte, []byte, error) {
		visti = args
		return []byte(xmlConVersioni), nil, nil
	}
	defer func() { eseguiNmap = originale }()

	if _, err := (nmapscan{}).Execute(context.Background(), plugincontract.Input{
		Config: json.RawMessage(`{"host_path":"indirizzo"}`),
		Data:   map[string]any{"host": map[string]any{"indirizzo": "srv-01.interno.lan"}},
	}); err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if visti[len(visti)-1] != "srv-01.interno.lan" {
		t.Errorf("bersaglio = %v", visti)
	}
}

// Il manifest deve dichiarare nmap: e' cio' che fa rifiutare il caricamento del
// plugin quando il rootfs non lo contiene, invece di scoprirlo a scansione
// avviata.
func TestManifestDichiaraNmap(t *testing.T) {
	m := nmapscan{}.Manifest()
	if len(m.Requires) != 1 || m.Requires[0] != "nmap" {
		t.Fatalf("Requires = %v", m.Requires)
	}
}

// Gli esempi devono produrre una riga di comando valida: Argomenti è la
// validazione che Execute applica. Se l'esempio prende l'host dal nodo a
// monte si usa un indirizzo di documentazione.
func TestEsempiManifest(t *testing.T) {
	manifestcheck.Esempi(t, nmapscan{}.Manifest(), func(c config) error {
		host := c.Host
		if host == "" {
			host = "192.0.2.1"
		}
		_, err := Argomenti(c, host)
		return err
	})
}
