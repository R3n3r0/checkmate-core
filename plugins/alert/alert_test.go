package main

import (
	"context"
	"encoding/json"
	"testing"

	"go-va-continous-scanner/plugincontract"
)

func esegui(t *testing.T, cfg string, dati map[string]any) map[string]any {
	t.Helper()
	out, err := alert{}.Execute(context.Background(), plugincontractInput(cfg, dati))
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	return out.Data
}

func TestAlertSeveritaEDati(t *testing.T) {
	d := esegui(t, `{"title":"Porte nuove","severity":"critical"}`,
		map[string]any{"drift": map[string]any{"host": "10.0.0.1", "ports": []any{22.0}}})

	if d["severity"] != "critical" {
		t.Fatalf("severita' = %v, attesa critical", d["severity"])
	}
	a, ok := d["alert"].(map[string]any)
	if !ok {
		t.Fatalf("nessun allarme emesso: %v", d)
	}
	if a["title"] != "Porte nuove" {
		t.Errorf("titolo = %v", a["title"])
	}
	if a["fingerprint"] == "" || a["fingerprint"] == nil {
		t.Errorf("impronta mancante")
	}
	if a["details"] == nil {
		t.Errorf("il dato originale deve restare disponibile a valle")
	}
}

// Sotto soglia il nodo non deve emettere sulla porta alert: e' cio' che tiene
// spento il ramo della notifica.
func TestAlertSottoSogliaNonEmette(t *testing.T) {
	d := esegui(t, `{"severity":"low","min_severity":"high"}`, map[string]any{"drift": "qualcosa"})
	if _, c := d["alert"]; c {
		t.Fatalf("emesso un allarme sotto soglia: %v", d)
	}
	if d["severity"] != "low" {
		t.Errorf("la severita' va comunque riportata, ho %v", d["severity"])
	}
}

func TestAlertSogliaRaggiunta(t *testing.T) {
	d := esegui(t, `{"severity":"high","min_severity":"high"}`, map[string]any{"drift": "x"})
	if _, c := d["alert"]; !c {
		t.Fatalf("la soglia e' raggiunta, l'allarme doveva partire: %v", d)
	}
}

// La severita' letta dal dato vince su quella fissa: e' il caso in cui e' il
// plugin a monte a sapere quanto e' grave cio' che ha trovato.
func TestAlertSeveritaDalDato(t *testing.T) {
	d := esegui(t, `{"severity":"info","severity_path":"esito.livello"}`,
		map[string]any{"drift": map[string]any{"esito": map[string]any{"livello": "critical"}}})
	if d["severity"] != "critical" {
		t.Fatalf("severita' = %v, attesa critical dal dato", d["severity"])
	}
}

// Un percorso che punta a una scala diversa non deve far fallire il nodo: si
// ricade sulla severita' fissa.
func TestAlertSeveritaDalDatoSconosciuta(t *testing.T) {
	d := esegui(t, `{"severity":"medium","severity_path":"livello"}`,
		map[string]any{"drift": map[string]any{"livello": "P1"}})
	if d["severity"] != "medium" {
		t.Fatalf("severita' = %v, attesa medium (ripiego)", d["severity"])
	}
}

// L'impronta serve a riconoscere lo stesso problema fra esecuzioni diverse:
// deve essere stabile a parita' di contenuto, e non dipendere dall'ordine con
// cui Go visita le chiavi di una mappa.
func TestAlertImprontaStabile(t *testing.T) {
	dato := func() map[string]any {
		return map[string]any{"drift": map[string]any{
			"host": "10.0.0.1", "porta": 22.0, "servizio": "ssh", "note": "aperta", "zona": "dmz",
		}}
	}
	var prima string
	for i := 0; i < 20; i++ {
		d := esegui(t, `{"severity":"high"}`, dato())
		f := d["alert"].(map[string]any)["fingerprint"].(string)
		if i == 0 {
			prima = f
			continue
		}
		if f != prima {
			t.Fatalf("impronta instabile: %q vs %q", f, prima)
		}
	}

	diverso := esegui(t, `{"severity":"high"}`, map[string]any{"drift": map[string]any{"host": "10.0.0.2"}})
	if diverso["alert"].(map[string]any)["fingerprint"] == prima {
		t.Errorf("dati diversi devono dare impronte diverse")
	}
}

func TestAlertImprontaDaCampo(t *testing.T) {
	d := esegui(t, `{"severity":"high","fingerprint_path":"id"}`,
		map[string]any{"drift": map[string]any{"id": "CVE-2024-1", "rumore": "cambia ogni giro"}})
	if got := d["alert"].(map[string]any)["fingerprint"]; got != "CVE-2024-1" {
		t.Fatalf("impronta = %v, attesa CVE-2024-1", got)
	}
}

func TestAlertSommarioDaCampo(t *testing.T) {
	d := esegui(t, `{"severity":"high","summary_path":"msg"}`,
		map[string]any{"drift": map[string]any{"msg": "3 porte nuove su 10.0.0.1"}})
	if got := d["alert"].(map[string]any)["summary"]; got != "3 porte nuove su 10.0.0.1" {
		t.Fatalf("sommario = %v", got)
	}
}

func TestAlertSenzaDato(t *testing.T) {
	if _, err := (alert{}).Execute(context.Background(), plugincontractInput(`{}`, nil)); err == nil {
		t.Fatal("senza dato in ingresso il nodo deve fallire, non inventare un allarme")
	}
}

func TestAlertSeveritaNonValida(t *testing.T) {
	if _, err := (alert{}).Execute(context.Background(),
		plugincontractInput(`{"severity":"catastrofica"}`, map[string]any{"drift": "x"})); err == nil {
		t.Fatal("una severita' fuori scala deve essere un errore di configurazione")
	}
}

func TestAlertPortaTollerante(t *testing.T) {
	// L'edge puo' essere collegato a una porta con altro nome: se il dato e'
	// uno solo, e' chiaramente quello.
	d := esegui(t, `{"severity":"high"}`, map[string]any{"qualsiasi": "x"})
	if _, c := d["alert"]; !c {
		t.Fatalf("il dato unico va accettato comunque: %v", d)
	}
}

func plugincontractInput(cfg string, dati map[string]any) plugincontract.Input {
	return plugincontract.Input{Config: json.RawMessage(cfg), Data: dati}
}
